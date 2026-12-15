#pragma once
#include <abstraction/ipc/client.hpp>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <forward_list>
#include <new>
#include <random>
#include <stdexcept>
#include <type_traits>
#include <utility>
#if defined(ABSTRACTION_IPC_SHARED) && (defined(__linux__) || defined(__APPLE__))
#include <dlfcn.h>
#endif

namespace abstraction { namespace ipc {
constexpr uint32_t kDefaultMaxFrame = static_cast<uint32_t>(constants::kIpcDefaultMaxFrame);
// The largest maximum frame a client binding accepts (IPC-F1).
constexpr uint32_t kClientMaxFrame = static_cast<uint32_t>(constants::kIpcClientMaxFrame);
constexpr uint32_t kWireMaxFrame = static_cast<uint32_t>(constants::kIpcWireMaxFrame);
// The receiver's fallback framing budget.
constexpr uint32_t kDefaultCallBudgetMs = static_cast<uint32_t>(constants::kIpcDefaultCallBudgetMs);
// A FrameTransport timeout of 0 adds no limit: the call ends at its caller's
// deadline, cancellation or the connection's close (IPC-D1). Client libraries
// pass this, never ipc_default_call_budget_ms or ipc_io_idle_ms.
constexpr uint32_t kNoCallLimit = 0;
// ipc_io_idle_ms (identity.thrift): the receivers' stalled-I/O limit (IPC-D6).
constexpr uint32_t kIoIdleMs = 5000;

class FrameError : public std::runtime_error {
public:
    Status status;
    explicit FrameError(const char* message, Status s = Status::IoError)
        : std::runtime_error(message), status(s) {}
    FrameError(const std::string& message, Status s)
        : std::runtime_error(message), status(s) {}
};

class FrameTransport;
namespace detail {
struct GeneratedFrameCall;

struct SessionFunctions {
    decltype(&oa_ipc_features) features = nullptr;
    decltype(&oa_ipc_session_call_timed) timed = nullptr;

    static SessionFunctions loaded() noexcept;
};

#if defined(ABSTRACTION_IPC_DETAIL_LINK_TIMED)
inline SessionFunctions SessionFunctions::loaded() noexcept {
    return {&oa_ipc_features, &oa_ipc_session_call_timed};
}
#elif defined(ABSTRACTION_IPC_SHARED) && defined(_WIN32)
template <class Function>
HMODULE session_module(Function function) noexcept {
    HMODULE module = nullptr;
    if (function)
        ::GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(function), &module);
    return module;
}

template <class Function>
Function session_symbol(HMODULE owner, const char* name) noexcept {
    const auto symbol = ::GetProcAddress(owner, name);
    return symbol && session_module(symbol) == owner ? reinterpret_cast<Function>(symbol) : nullptr;
}

inline SessionFunctions SessionFunctions::loaded() noexcept {
    const auto owner = session_module(&oa_ipc_session_call);
    if (!owner) return {};
    return {session_symbol<decltype(SessionFunctions::features)>(owner, "oa_ipc_features"),
            session_symbol<decltype(SessionFunctions::timed)>(owner, "oa_ipc_session_call_timed")};
}
#elif defined(ABSTRACTION_IPC_SHARED) && (defined(__linux__) || defined(__APPLE__))
template <class Function>
Function session_symbol(void* handle, const Dl_info& owner, const char* name) noexcept {
    const auto symbol = ::dlsym(handle, name);
    Dl_info actual{};
    return symbol && ::dladdr(symbol, &actual) && actual.dli_fbase == owner.dli_fbase
        ? reinterpret_cast<Function>(symbol) : nullptr;
}

inline SessionFunctions SessionFunctions::loaded() noexcept {
    Dl_info owner{};
    if (!::dladdr(reinterpret_cast<const void*>(&oa_ipc_session_call), &owner) || !owner.dli_fname)
        return {};
    // The base call is linked to its owner. Inspect that already-loaded
    // module only, and refuse exports provided by its dependencies.
    const auto handle = ::dlopen(owner.dli_fname, RTLD_NOLOAD | RTLD_LAZY | RTLD_LOCAL);
    if (!handle) return {};
    const SessionFunctions functions{
        session_symbol<decltype(SessionFunctions::features)>(handle, owner, "oa_ipc_features"),
        session_symbol<decltype(SessionFunctions::timed)>(handle, owner, "oa_ipc_session_call_timed")};
    ::dlclose(handle);
    return functions;
}
#elif !defined(ABSTRACTION_IPC_SHARED)
inline SessionFunctions SessionFunctions::loaded() noexcept {
    // Older packaged static targets have the feature query and plain call.
    return {&oa_ipc_features, nullptr};
}
#else
inline SessionFunctions SessionFunctions::loaded() noexcept { return {}; }
#endif

// Internal classification retained before FrameError's public projection.
// Only the transport may assert that no request bytes were sent.
class PreSendFrameError final : public FrameError {
    friend class ::abstraction::ipc::FrameTransport;
    PreSendFrameError(const std::string& message,Status status):FrameError(message,status){}
};
}

inline const char* status_name(Status status) {
    // ABI-1 status codes are consecutive in their published C order.
    static constexpr const char* names[] = {
        "ok", "timeout", "disconnected", "io_error", "invalid_argument", "no_memory",
        "internal_error", "cancelled", "untrusted", "proof_unavailable", "open_io_error",
        "too_large", "busy",
    };
    const auto index = static_cast<uint32_t>(status);
    return index < sizeof names / sizeof names[0] ? names[index] : "unknown";
}

// Names what installed-runtime selection looked for and the next step. The
// Go client reports the same cases as "select installed runtime: ...".
inline std::string runtime_selection_failure(Status status) {
    std::string reason;
    switch (status) {
    case Status::Untrusted: reason = "no trusted runtime installation"; break;
    case Status::ProofUnavailable: reason = "trusted installation selection is not implemented on this platform"; break;
    case Status::Timeout: reason = "timed out"; break;
    case Status::Cancelled: reason = "cancelled"; break;
    default: reason = "installation query failed"; break;
    }
    const char* looked_for =
#ifdef _WIN32
        "the OpenAbstractions runtime MSI registered for the current account";
#elif defined(__linux__)
        "the loaded systemd user unit abstraction-runtime.service";
#elif defined(__APPLE__)
        "the per-user LaunchAgent com.openabstractions.runtime";
#else
        "nothing: this platform has no installed-runtime selector";
#endif
    const char* alternative =
#ifdef __APPLE__
        ". Install and start the runtime, or construct the client with an explicit endpoint and server expectation";
#else
        ". Install and start the runtime, or for a runtime you started yourself construct the client with its "
        "endpoint, e.g. ResolutionClient(runtime_endpoint()) to use ABSTRACTION_RUNTIME_ENDPOINT";
#endif
    return "select installed runtime: " + reason + " (" + status_name(status) + "); looked for " + looked_for +
        alternative;
}

// Names the endpoint a connection could not reach and the next step.
inline std::string connect_failure(const std::string& endpoint, Status status) {
    std::string reason;
    switch (status) {
    case Status::Untrusted: reason = "the listening process is not the expected runtime"; break;
    case Status::ProofUnavailable: reason = "server identity proof is unavailable on this platform"; break;
    case Status::Timeout: reason = "no runtime accepted the connection before the deadline"; break;
    case Status::Cancelled: reason = "cancelled while connecting"; break;
    default: reason = "no runtime accepted the connection"; break;
    }
    return "connect " + endpoint + ": " + reason + " (" + status_name(status) +
        "). Start the runtime (openabstractions start, or openabstractions serve runtime --isolated <name> "
        "--state-dir <dir>) or correct the endpoint";
}

// Snapshot independently selected installation evidence within the caller budget.
inline ServerExpectation select_runtime(Deadline deadline, const CancellationToken& token = {}) {
    const auto ms = detail::abi_budget(deadline);
    oa_ipc_runtime_selection* raw = nullptr;
    auto status = oa_ipc_select_runtime(ms, token.handle_.get(), &raw);
    std::unique_ptr<oa_ipc_runtime_selection, decltype(&oa_ipc_runtime_selection_release)>
        selection(raw, oa_ipc_runtime_selection_release);
    if (status != OA_IPC_OK)
        throw FrameError(runtime_selection_failure(static_cast<Status>(status)), static_cast<Status>(status));
    const auto* value = oa_ipc_selected_server(selection.get());
    if (!value || value->version != 1 || !value->principal || !value->program)
        throw FrameError("select installed runtime: the selection returned no usable server identity", Status::ProofUnavailable);
    return {value->principal_kind, std::string(value->principal, value->principal_length),
            std::string(value->program, value->program_length), true};
}

// New connection per operation. Millisecond timeout spans connect/send/read.
// EOF completion of write_frame is not an application success acknowledgement.
class FrameTransport {
public:
    // max_frame bounds requests and replies. At zero or kDefaultMaxFrame the
    // caller has set no maximum: replies keep kDefaultMaxFrame, and a request
    // past one frame travels in parts on the endpoint's channel, with sessions
    // or without, when the endpoint takes them (IPC-S13).
    // A configured zero leaves the call unbudgeted.
    explicit FrameTransport(std::string endpoint, uint32_t timeout_ms = 0,
                            uint32_t max_frame = kDefaultMaxFrame)
        : endpoint_(std::move(endpoint)), timeout_(timeout_ms),
          limit_(max_frame ? max_frame : kDefaultMaxFrame) {}

    // Signed callers can configure an expired budget without an unsigned conversion.
    template <class Integer, std::enable_if_t<std::is_integral_v<Integer> && std::is_signed_v<Integer>, int> = 0>
    FrameTransport(std::string endpoint, Integer timeout_ms, uint32_t max_frame = kDefaultMaxFrame)
        : FrameTransport(std::move(endpoint), checked_timeout(timeout_ms), max_frame) {
        if (timeout_ms < 0) deadline_ = Deadline::min();
    }

    // An absolute deadline is shared by every exchange using this transport.
    FrameTransport(std::string endpoint, Deadline deadline, uint32_t max_frame = kDefaultMaxFrame)
        : endpoint_(std::move(endpoint)), timeout_(0), limit_(max_frame ? max_frame : kDefaultMaxFrame),
          deadline_(deadline) {}

    // The caller's absolute deadline owns the call budget.
    FrameTransport with_call_deadline(Deadline deadline) const {
        auto copy = *this;
        copy.deadline_ = deadline;
        return copy;
    }

    // Each call's timeout grows by wait_ms, the time the receiver may hold one
    // call's reply, as a generated call's wait_ms declares it. An absolute
    // deadline or no timeout stays as it is.
    FrameTransport with_call_wait(uint32_t wait_ms) const {
        auto copy = *this;
        if (!deadline_ && timeout_ && wait_ms)
            copy.timeout_ = wait_ms > UINT32_MAX - timeout_ ? UINT32_MAX : timeout_ + wait_ms;
        return copy;
    }

    // Cancellation affects waiting for calls using this copy. It never sends
    // provider cancellation or changes the original transport.
    FrameTransport with_cancellation(CancellationToken token) const {
        auto copy = *this;
        copy.cancellation_ = std::move(token);
        return copy;
    }

    FrameTransport with_server_expectation(std::optional<ServerExpectation> server) const {
        auto copy = *this; copy.server_ = std::move(server); return copy;
    }
    // Sessions (the default) put every call of this process to the endpoint on
    // one channel (FRAMING.md "Channels"). with_sessions(false) opens a
    // connection per call, for a peer that neither answers nor closes an
    // oversized header.
    FrameTransport with_sessions(bool sessions = true) const {
        auto copy = *this; copy.sessions_ = sessions; return copy;
    }
    void write_frame(std::string_view frame) {
        check_size(frame.size());
        session_call(frame, true);
    }

    std::string exchange_frame(std::string_view frame) {
        check_size(frame.size());
        return session_call(frame, false);
    }

private:
    friend struct detail::GeneratedFrameCall;

    template <class Integer>
    static uint32_t checked_timeout(Integer timeout_ms) {
        if (timeout_ms < 0) return 0;
        if (static_cast<std::make_unsigned_t<Integer>>(timeout_ms) > UINT32_MAX)
            throw FrameError("configured timeout is out of range", Status::InvalidArgument);
        return static_cast<uint32_t>(timeout_ms);
    }

    Deadline operation_deadline() const {
        if (deadline_) return *deadline_;
        return timeout_ ? Clock::now() + std::chrono::milliseconds(timeout_) : Deadline::max();
    }
    // Nothing is sent: the refusal is the transport's pre-send assertion.
    void check_size(size_t size) const {
        if (limit_ == kDefaultMaxFrame) {
            if (size > limit_ && !continued(size))
                throw detail::PreSendFrameError("request too large", Status::TooLarge);
            return;
        }
        if (size > limit_ || size > kWireMaxFrame)
            throw detail::PreSendFrameError("frame too large", Status::InvalidArgument);
    }
    // The largest request this client sends in one frame.
    uint32_t request_limit(size_t) const { return limit_; }
    // A request past the default maximum goes in parts when the library
    // carries them; the endpoint's answer decides the rest.
    bool continued(size_t size) const {
        if (size <= limit_ || limit_ != kDefaultMaxFrame) return false;
        const auto functions = detail::SessionFunctions::loaded();
        return functions.features && (functions.features() & OA_IPC_FEATURE_CONTINUED);
    }
    std::string endpoint_;
    uint32_t timeout_, limit_;
    std::optional<Deadline> deadline_;
    CancellationToken cancellation_;
    std::optional<ServerExpectation> server_;
    bool sessions_ = true;

    std::string session_call(std::string_view frame, bool one_way,
            oa_ipc_retime_fn retime = nullptr, void* context = nullptr) const {
        const auto deadline = operation_deadline();
        if (deadline <= Clock::now()) throw FrameError("call deadline expired", Status::Timeout);
        const auto functions = detail::SessionFunctions::loaded();
        const auto features = functions.features ? functions.features() : 0;
        const bool xpc = endpoint_.compare(0, 4, "xpc:") == 0;
        if (xpc && !(features & OA_IPC_FEATURE_XPC))
            throw FrameError("native XPC transport unavailable", Status::ProofUnavailable);
        const bool parts = frame.size() > limit_ && continued(frame.size()), single = !sessions_ && !xpc && !parts;
        if (single && !(features & OA_IPC_FEATURE_SINGLE_EXCHANGE))
            throw FrameError("native single-exchange transport unavailable", Status::ProofUnavailable);
        const bool report_open = !xpc && (features & OA_IPC_FEATURE_OPEN_FAILURE) != 0;
        const auto ms = detail::abi_budget(deadline);
        if (ms == 0) throw FrameError("call deadline expired", Status::Timeout);
        // An older ABI-1 library accepts the sentinel as a long local limit.
        // Use the ordinary path there so it cannot put that fallback on wire.
        const bool retime_budget = ms != OA_IPC_NO_BUDGET || (features & OA_IPC_FEATURE_CALLER_BUDGET);
        oa_ipc_server_expectation expected{};
        if (server_)
            expected = detail::native_expectation(*server_, features);
        oa_ipc_reply* raw = nullptr;
        size_t sent = 0;
        const auto flags = (one_way ? OA_IPC_CALL_ONE_WAY : 0) | (single ? OA_IPC_CALL_SINGLE_EXCHANGE : 0) |
            (report_open ? OA_IPC_CALL_REPORT_OPEN_FAILURE : 0) |
            (parts ? OA_IPC_CALL_CONTINUED : 0);
        const auto* server = server_ ? &expected : nullptr;
        const auto status = static_cast<Status>(retime_budget && retime && !one_way && !single && !xpc && functions.timed &&
                (features & OA_IPC_FEATURE_TIMED_CALL)
            ? functions.timed(endpoint_.data(), endpoint_.size(), ms, cancellation_.handle_.get(), server,
                frame.data(), frame.size(), limit_, flags, retime, context, &raw, &sent)
            : oa_ipc_session_call(endpoint_.data(), endpoint_.size(), ms, cancellation_.handle_.get(), server,
                frame.data(), frame.size(), limit_, flags, &raw, &sent));
        std::unique_ptr<oa_ipc_reply, decltype(&oa_ipc_reply_release)> reply(raw, oa_ipc_reply_release);
        if (status != Status::Ok) {
            if (status == Status::InvalidArgument) throw FrameError("frame too large", status);
            if (status == Status::TooLarge)
                throw detail::PreSendFrameError("request too large for " + endpoint_, status);
            if (status == Status::Busy)
                throw detail::PreSendFrameError(endpoint_ + " holds too many large requests (busy); the request was not "
                    "dispatched and may be sent again", status);
            if (status == Status::ProofUnavailable)
                throw FrameError("frame proof unavailable: receiver caller-proof refusal or local proof facility unavailable", status);
            if (!frame.empty() && report_open && status==Status::OpenIoError)
                throw detail::PreSendFrameError(connect_failure(endpoint_,status),status);
            throw FrameError("frame exchange with " + endpoint_ + " failed (" + status_name(status) +
                "); the request may have reached the runtime", status);
        }
        if (one_way) return {};
        size_t length = 0;
        const auto* data = oa_ipc_reply_data(reply.get(), &length);
        return std::string(data ? reinterpret_cast<const char*>(data) : "", length);
    }
};

namespace detail {
struct GeneratedFrameCall {
    template <class Transport, class Build,
              std::enable_if_t<std::is_same_v<Transport, FrameTransport>, int> = 0>
    static std::string exchange(Transport& transport, std::string_view frame, Build build) {
        transport.check_size(frame.size());
        struct Retiming {
            Build build;
            std::string_view original;
            std::size_t limit;
            // Each frame stays at its own address across repeated callbacks.
            std::forward_list<std::string> frames;
        } retiming{build, frame, transport.request_limit(frame.size()), {}};
        const auto retime = [](void* context, uint32_t remaining_ms,
                const void** frame, size_t* length) noexcept -> oa_ipc_status {
            auto& self = *static_cast<Retiming*>(context);
            std::string_view sent = self.original;
            try {
                std::string rebuilt;
                self.build(remaining_ms, rebuilt);
                // As in Go, retain the original if the timeout member
                // would take the frame past its bound (IPC-A1).
                if (rebuilt.size() <= self.limit && rebuilt.size() < kWireMaxFrame) {
                    self.frames.emplace_front(std::move(rebuilt));
                    sent = self.frames.front();
                }
            } catch (const std::bad_alloc&) {
                return OA_IPC_NO_MEMORY;
            } catch (...) {
                return OA_IPC_INVALID_ARGUMENT;
            }
            *frame = sent.data();
            *length = sent.size();
            return OA_IPC_OK;
        };
        return transport.session_call(frame, false, retime, &retiming);
    }
};
}

// Fills bytes from the operating system's random source: /dev/urandom, or on
// Windows std::random_device, which the Microsoft C++ library reads from
// RtlGenRandom through rand_s. Generated idempotency keys take their nonce
// here (RULINGS-2026-11-24-generated-only-2.md, 2).
inline void random_bytes(void* bytes, std::size_t length) {
#if defined(_WIN32)
    std::random_device source;
    auto* out = static_cast<unsigned char*>(bytes);
    for (std::size_t at = 0; at < length; at += sizeof(unsigned int)) {
        const unsigned int value = source();
        std::memcpy(out + at, &value, length - at < sizeof value ? length - at : sizeof value);
    }
#else
    std::FILE* source = std::fopen("/dev/urandom", "rb");
    const bool read = source && std::fread(bytes, 1, length, source) == length;
    if (source) std::fclose(source);
    if (!read) throw FrameError("system random source unavailable", Status::IoError);
#endif
}
}}
