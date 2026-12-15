#include <abstraction/ipc/client.h>
#include <abstraction/ipc/bootstrap.hpp>
#include <cstring>
#include <system_error>
#include "client_core.h"
#include "runtime_selection.h"
#include "runtime_activation.h"
#include "session_test_hooks.h"
#include <new>
#include <algorithm>
#include <atomic>
#include <iterator>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>
struct oa_ipc_runtime_selection {
    abstraction::ipc_internal::RuntimeIdentity identity;
    oa_ipc_server_expectation expectation{};
    explicit oa_ipc_runtime_selection(abstraction::ipc_internal::RuntimeIdentity value) : identity(std::move(value)) {
        expectation={OA_IPC_SERVER_EXPECTATION_V1_SIZE,1,identity.kind,0,identity.principal.data(),identity.principal.size(),identity.program.data(),identity.program.size(),0,0};
    }
};
static oa_ipc_status status(const oa_ipc_connection* c) {
    using abstraction::local_stream::Status;
    switch (c->stream.status()) {
    case Status::Ok: return c->trust_status;
    case Status::Timeout: return OA_IPC_TIMEOUT;
    case Status::Cancelled: return OA_IPC_CANCELLED;
    case Status::Disconnected: return OA_IPC_DISCONNECTED;
    default: return OA_IPC_IO_ERROR;
    }
}
static oa_ipc_status checked_status(oa_ipc_connection* c) {
    if (!c->server) return status(c); // Preserve endpoint-only compatibility behavior.
    if (!c->stream.check_budget()) return status(c);
    if (c->trust_status == OA_IPC_OK && c->server && !c->server->check()) c->trust_status = OA_IPC_UNTRUSTED;
    // Preserve cancellation/deadline if a metadata query consumed the budget.
    c->stream.check_budget();
    return status(c);
}
static abstraction::local_stream::Deadline call_deadline(uint32_t timeout_ms) {
    using namespace abstraction::local_stream;
    return timeout_ms == OA_IPC_NO_BUDGET ? no_deadline : Clock::now() + std::chrono::milliseconds(timeout_ms);
}
static oa_ipc_status open_stream(const std::string& path, abstraction::local_stream::Deadline deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation, oa_ipc_connection** out) {
    if (path.find('\0') != std::string::npos || path.compare(0, 4, "xpc:") == 0)
        return OA_IPC_INVALID_ARGUMENT;
    auto guard = expectation ? std::make_unique<abstraction::ipc_internal::ServerGuard>(*expectation) : nullptr;
    auto state = cancellation ? cancellation->state : std::shared_ptr<abstraction::local_stream::Cancellation>{};
    auto connection = std::make_unique<oa_ipc_connection>(path, deadline, std::move(state));
    const auto opened = status(connection.get());
    if (opened != OA_IPC_OK) return opened;
    if (guard) {
        connection->trust_status = guard->capture(connection->stream);
        connection->server = std::move(guard);
        const auto verified = checked_status(connection.get());
        if (verified != OA_IPC_OK) return verified;
    }
    *out = connection.release();
    return OA_IPC_OK;
}
extern "C" {
oa_ipc_status oa_ipc_select_runtime(uint32_t timeout_ms, oa_ipc_cancellation* cancellation, oa_ipc_runtime_selection** out) {
    if(!out)return OA_IPC_INVALID_ARGUMENT;
    *out=nullptr;
    try {
        abstraction::ipc_internal::RuntimeIdentity selected;
        const auto deadline=call_deadline(timeout_ms);
        auto status=abstraction::ipc_internal::select_runtime_identity(selected,deadline,cancellation?cancellation->state.get():nullptr);
        if(status!=OA_IPC_OK)return status;
        *out=new oa_ipc_runtime_selection(std::move(selected));
        return OA_IPC_OK;
    } catch(const std::bad_alloc&){return OA_IPC_NO_MEMORY;}
      catch(...){return OA_IPC_INTERNAL_ERROR;}
}
const oa_ipc_server_expectation* oa_ipc_selected_server(const oa_ipc_runtime_selection* selected) {
    return selected?&selected->expectation:nullptr;
}
void oa_ipc_runtime_selection_release(oa_ipc_runtime_selection* selected) { delete selected; }
oa_ipc_status oa_ipc_activate_runtime(const oa_ipc_server_expectation* expected,uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation,int32_t* outcome) {
    if(!outcome)return OA_IPC_INVALID_ARGUMENT;
    *outcome=OA_IPC_ACTIVATION_NONE;
    if(!abstraction::ipc_internal::ServerGuard::valid_input(expected))return OA_IPC_INVALID_ARGUMENT;
    const auto deadline=call_deadline(timeout_ms);
    try {
        auto signal=cancellation?cancellation->state:std::shared_ptr<abstraction::local_stream::Cancellation>{};
        abstraction::ipc_internal::RuntimeIdentity identity{expected->principal_kind,
            std::string(expected->principal,expected->principal_length),std::string(expected->program,expected->program_length)};
        auto result=abstraction::ipc_internal::activate_runtime(identity,deadline,signal.get(),*outcome);
        if(result!=OA_IPC_OK)*outcome=OA_IPC_ACTIVATION_NONE;
        return result;
    }catch(const std::bad_alloc&){*outcome=OA_IPC_ACTIVATION_NONE;return OA_IPC_NO_MEMORY;}
     catch(...){*outcome=OA_IPC_ACTIVATION_NONE;return OA_IPC_INTERNAL_ERROR;}
}
uint32_t oa_ipc_version(void) { return 1; }
uint32_t oa_ipc_features(void) {
    constexpr uint32_t shared = OA_IPC_FEATURE_SINGLE_EXCHANGE | OA_IPC_FEATURE_OPEN_FAILURE |
        OA_IPC_FEATURE_TIMED_CALL | OA_IPC_FEATURE_CALLER_BUDGET;
#if defined(_WIN32)||defined(__linux__)
    return shared | OA_IPC_FEATURE_RUNTIME_ACTIVATION | OA_IPC_FEATURE_CONTINUED |
        abstraction::ipc_internal::runtime_signer::feature();
#else
#ifdef __APPLE__
    // The XPC peer requirement cannot admit an unsigned runtime, so this
    // library leaves the runtime publisher check on macOS to the binding's
    // log line and reports no runtime signer feature there. Parts travel
    // on the XPC session.
    if (oa_xpc_available()) return shared | OA_IPC_FEATURE_XPC | OA_IPC_FEATURE_CONTINUED;
#endif
    return shared;
#endif
}
oa_ipc_status oa_ipc_runtime_endpoint(char* buffer, size_t capacity, size_t* required) {
    if (!required) return OA_IPC_INVALID_ARGUMENT;
    *required = 0;
    if ((!buffer && capacity) || (buffer && !capacity)) return OA_IPC_INVALID_ARGUMENT;
    try {
        const auto endpoint = abstraction::ipc::runtime_endpoint();
        *required = endpoint.size() + 1;
        if (!buffer) return OA_IPC_OK;
        if (capacity < *required) return OA_IPC_INVALID_ARGUMENT;
        std::memcpy(buffer, endpoint.c_str(), *required);
        return OA_IPC_OK;
    } catch (const std::bad_alloc&) { *required=0; return OA_IPC_NO_MEMORY; }
      catch (const std::system_error&) { *required=0; return OA_IPC_IO_ERROR; }
      catch (...) { *required=0; return OA_IPC_INTERNAL_ERROR; }
}
oa_ipc_status oa_ipc_current_principal(uint32_t* kind, char* buffer, size_t capacity, size_t* required) {
    if (kind) *kind = 0;
    if (required) *required = 0;
    if (!kind || !required || (!buffer && capacity) || (buffer && !capacity))
        return OA_IPC_INVALID_ARGUMENT;
    try {
#ifdef _WIN32
        const auto principal = abstraction::ipc::process_user_sid();
        const uint32_t principal_kind = OA_IPC_PRINCIPAL_WINDOWS_SID;
#else
        const auto principal = std::to_string(abstraction::ipc::process_effective_uid());
        const uint32_t principal_kind = OA_IPC_PRINCIPAL_POSIX_UID;
#endif
        if (principal.empty()) return OA_IPC_INTERNAL_ERROR;
        *required = principal.size() + 1;
        if (buffer && capacity < *required) return OA_IPC_INVALID_ARGUMENT;
        if (buffer) std::memcpy(buffer, principal.c_str(), *required);
        *kind = principal_kind;
        return OA_IPC_OK;
    } catch (const std::bad_alloc&) { *required=0; return OA_IPC_NO_MEMORY; }
      catch (const std::system_error&) { *required=0; return OA_IPC_IO_ERROR; }
      catch (...) { *required=0; return OA_IPC_INTERNAL_ERROR; }
}

oa_ipc_status oa_ipc_cancellation_create(oa_ipc_cancellation** out) {
    if (!out) return OA_IPC_INVALID_ARGUMENT;
    *out=nullptr;
    try {*out=new oa_ipc_cancellation;return OA_IPC_OK;}
    catch(const std::bad_alloc&){return OA_IPC_NO_MEMORY;}
    catch(...){return OA_IPC_INTERNAL_ERROR;}
}
void oa_ipc_cancellation_signal(oa_ipc_cancellation* c) {
    if (!c) return;
    c->state->signal();
#ifdef __APPLE__
    oa_xpc_cancel_fire(c->xpc);
#endif
}
void oa_ipc_cancellation_release(oa_ipc_cancellation* c) {try{delete c;}catch(...){}}

oa_ipc_status oa_ipc_open(const char* endpoint, size_t length, uint32_t timeout_ms, oa_ipc_connection** out) {
    return oa_ipc_open_cancelable(endpoint,length,timeout_ms,nullptr,out);
}
oa_ipc_status oa_ipc_open_cancelable(const char* endpoint,size_t length,uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation,oa_ipc_connection** out) {
    if (!out) return OA_IPC_INVALID_ARGUMENT;
    *out = nullptr;
    if (!endpoint || !length) return OA_IPC_INVALID_ARGUMENT;
    const auto deadline = call_deadline(timeout_ms);
    try {
        return open_stream(std::string(endpoint, length), deadline, cancellation, nullptr, out);
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
oa_ipc_status oa_ipc_open_verified(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation, oa_ipc_connection** out) {
    if (!out) return OA_IPC_INVALID_ARGUMENT;
    *out = nullptr;
    if (!endpoint || !length || !abstraction::ipc_internal::ServerGuard::valid_input(expectation)) return OA_IPC_INVALID_ARGUMENT;
    const auto deadline = call_deadline(timeout_ms);
    try {
        return open_stream(std::string(endpoint, length), deadline, cancellation, expectation, out);
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}

oa_ipc_status oa_ipc_write(oa_ipc_connection* c, const void* bytes, size_t length, size_t* moved) {
    if (moved) *moved = 0;
    if (!c || !moved || (!bytes && length)) return OA_IPC_INVALID_ARGUMENT;
    try {
        const auto before = checked_status(c);
        if (before != OA_IPC_OK) return before;
        c->stream.write_all(std::string_view(bytes ? static_cast<const char*>(bytes) : "", length), moved);
        return status(c);
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
oa_ipc_status oa_ipc_read(oa_ipc_connection* c, void* bytes, size_t capacity, size_t* moved) {
    if (moved) *moved = 0;
    if (!c || !bytes || !capacity || !moved) return OA_IPC_INVALID_ARGUMENT;
    try {
        const auto before = checked_status(c);
        if (before != OA_IPC_OK) return before;
        c->stream.read_some(bytes, capacity, *moved);
        const auto after = checked_status(c);
        if (after == OA_IPC_UNTRUSTED) *moved = 0;
        return after;
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
void oa_ipc_close(oa_ipc_connection* c) { try { delete c; } catch (...) {} }
}

// ---------------------------------------------------------------- sessions ---
// The client half of listen/FRAMING.md "Sessions", shared by every language
// that loads this library. Constants and rules match the Go listen package.
#ifdef ABSTRACTION_IPC_TEST_HOOKS
namespace abstraction { namespace ipc_internal {
SessionWriteHook session_test_write = nullptr;
SessionOpenHook session_test_open = nullptr;
SessionNowHook session_test_now = nullptr;
std::atomic<int> server_guard_test_opens{0};
}}
#endif
namespace abstraction { namespace ipc_core {
constexpr auto kPoolIdle = std::chrono::seconds(10);
constexpr size_t kPoolPerEndpoint = 4;
constexpr auto kSingleMemory = std::chrono::seconds(30);

struct Idle { oa_ipc_connection* connection; SessionClock::time_point since; };
enum class TimedPeerMode { probe, plain, single };
struct TimedPeer { TimedPeerMode mode; SessionClock::time_point until; };
struct Pool {
    std::mutex mu;
    std::unordered_map<std::string, std::vector<Idle>> idle;
    std::unordered_map<std::string, SessionClock::time_point> single;
    std::unordered_map<std::string, TimedPeer> timed_peers;
};
// Never destroyed: a pooled connection may be in use while the process exits.
Pool& pool() { static Pool* p = new Pool; return *p; }

std::string pool_key(const std::string& endpoint, const oa_ipc_server_expectation* e) {
    std::string key = endpoint;
    if (e) {
        key.push_back('\0'); key += std::to_string(e->principal_kind);
        key.push_back('\0'); key.append(e->principal, e->principal_length);
        key.push_back('\0'); key.append(e->program, e->program_length);
        key.push_back(e->version == 2 && e->require_runtime_signer ? 'S' : 'U');
    }
    return key;
}
bool is_single(const std::string& key, SessionClock::time_point now) {
    auto& p = pool();
    std::lock_guard<std::mutex> lock(p.mu);
    auto it = p.single.find(key);
    if (it == p.single.end()) return false;
    if (now < it->second) return true;
    p.single.erase(it);
    return false;
}
void mark_single(const std::string& key) {
    auto& p = pool();
    std::lock_guard<std::mutex> lock(p.mu);
    p.single[key] = SessionClock::now() + kSingleMemory;
}
SessionClock::time_point timed_peer_now() {
#ifdef ABSTRACTION_IPC_TEST_HOOKS
    if (abstraction::ipc_internal::session_test_now) return abstraction::ipc_internal::session_test_now();
#endif
    return SessionClock::now();
}
TimedPeerMode timed_mode(const std::string& key) {
    auto& p = pool();
    std::lock_guard<std::mutex> lock(p.mu);
    auto it = p.timed_peers.find(key);
    if (it == p.timed_peers.end()) return TimedPeerMode::probe;
    if (timed_peer_now() < it->second.until) return it->second.mode;
    p.timed_peers.erase(it);
    return TimedPeerMode::probe;
}
void remember_timed_peer(const std::string& key, TimedPeerMode mode) {
    auto& p = pool();
    std::lock_guard<std::mutex> lock(p.mu);
    p.timed_peers[key] = {mode, timed_peer_now() + kSingleMemory};
}
oa_ipc_connection* take(const std::string& key, bool timed = false, bool answered = false) {
    auto& p = pool();
    for (;;) {
        Idle last{};
        {
            std::lock_guard<std::mutex> lock(p.mu);
            auto it = p.idle.find(key);
            if (it == p.idle.end()) return nullptr;
            auto& list = it->second;
            const auto match = std::find_if(list.rbegin(), list.rend(), [timed, answered](const Idle& entry) {
                return entry.connection->timed_session == timed && entry.connection->hello_answered == answered;
            });
            if (match == list.rend()) return nullptr;
            last = *match;
            list.erase(std::prev(match.base()));
        }
        if (SessionClock::now() - last.since < kPoolIdle && last.connection->stream.idle_intact() &&
            last.connection->trust_status == OA_IPC_OK)
            return last.connection;
        oa_ipc_close(last.connection);
    }
}
void put(const std::string& key, oa_ipc_connection* c) {
    c->stream.rearm(SessionClock::now(), {});
    std::vector<oa_ipc_connection*> expired;
    const auto now = SessionClock::now();
    {
        auto& p = pool();
        std::lock_guard<std::mutex> lock(p.mu);
        auto& list = p.idle[key];
        while (!list.empty() && now - list.front().since >= kPoolIdle) {
            expired.push_back(list.front().connection);
            list.erase(list.begin());
        }
        if (list.size() < kPoolPerEndpoint) list.push_back({c, now});
        else expired.push_back(c);
    }
    for (auto* e : expired) oa_ipc_close(e);
}
uint32_t remaining_ms(SessionClock::time_point deadline) {
    if (deadline == abstraction::local_stream::no_deadline) return OA_IPC_NO_BUDGET;
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - SessionClock::now()).count();
    return left <= 0 ? 0 : static_cast<uint32_t>(std::min<decltype(left)>(left, OA_IPC_NO_BUDGET - 1));
}
void put_u32(unsigned char* out, uint32_t v) {
    out[0] = static_cast<unsigned char>(v >> 24); out[1] = static_cast<unsigned char>(v >> 16);
    out[2] = static_cast<unsigned char>(v >> 8); out[3] = static_cast<unsigned char>(v);
}
uint32_t get_u32(const unsigned char* in) {
    return (uint32_t(in[0]) << 24) | (uint32_t(in[1]) << 16) | (uint32_t(in[2]) << 8) | in[3];
}
oa_ipc_status write_all(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved) {
#ifdef ABSTRACTION_IPC_TEST_HOOKS
    if (abstraction::ipc_internal::session_test_write)
        return abstraction::ipc_internal::session_test_write(c, bytes, length, moved);
#endif
    return oa_ipc_write(c, bytes, length, moved);
}
oa_ipc_status read_exact(oa_ipc_connection* c, unsigned char* out, size_t length, size_t* got) {
    *got = 0;
    while (*got < length) {
        size_t n = 0;
        const auto status = oa_ipc_read(c, out + *got, length - *got, &n);
        if (status != OA_IPC_OK) return status;
        if (n == 0 || n > length - *got) return OA_IPC_INTERNAL_ERROR;
        *got += n;
    }
    return OA_IPC_OK;
}
oa_ipc_status read_proof_refusal(oa_ipc_connection* c) {
    unsigned char tokens[2];
    size_t got = 0;
    const auto status = read_exact(c, tokens, sizeof tokens, &got);
    if (status != OA_IPC_OK) return status;
    if (tokens[0] > 5 || tokens[1] > 8 || (tokens[0] == 0) != (tokens[1] == 0))
        return OA_IPC_IO_ERROR;
    return OA_IPC_PROOF_UNAVAILABLE;
}
oa_ipc_status request_refusal(uint32_t reason) {
    return reason == 1 ? OA_IPC_TOO_LARGE : reason == 2 ? OA_IPC_BUSY : OA_IPC_IO_ERROR;
}
oa_ipc_status read_refusal(oa_ipc_connection* c, uint32_t header) {
    if (header == kProofRefusal) return read_proof_refusal(c);
    unsigned char reason[4];
    size_t got = 0;
    const auto status = read_exact(c, reason, sizeof reason, &got);
    return status == OA_IPC_OK ? request_refusal(get_u32(reason)) : status;
}
// A receiver may refuse immediately after its request header and close before
// the client finishes writing the body. The caller exclusively owns c (including
// a connection removed from the pool). Inspect only the six-byte terminal
// control; every incomplete or different response preserves the write error.
oa_ipc_status refusal_after_write_error(oa_ipc_connection* c, oa_ipc_status write_error,
                                        bool opening_header) {
    if (write_error != OA_IPC_DISCONNECTED && write_error != OA_IPC_IO_ERROR) return write_error;
    unsigned char control[10]{};
    size_t expected = opening_header ? 4 : 6;
    bool accepted = false;
    for (size_t used = 0; used < expected;) {
        if (c->server && !c->server->check()) return write_error;
        size_t moved = 0;
        if (!c->stream.read_after_failed_write(control + used, expected - used, moved)) return write_error;
        if (c->server && !c->server->check()) return write_error;
        if (moved == 0 || moved > expected - used) return write_error;
        used += moved;
        if (opening_header && used >= 4 && expected == 4 &&
            (get_u32(control) == kSessionAccept || get_u32(control) == kSessionDecline ||
             get_u32(control) == kSessionUnsupported)) {
            accepted = true;
            expected = 10;
            continue;
        }
        const size_t offset = accepted ? 4 : 0;
        if (opening_header && !accepted && used < 4) continue;
        for (size_t i = offset; i < used && i < offset + 3; ++i)
            if (control[i] != 0xFF) return write_error;
        if (used >= offset + 4 && control[offset + 3] != 0xFE) return write_error;
        if (opening_header && !accepted && used == 4 && get_u32(control) == kProofRefusal)
            expected = 6;
    }
    const unsigned char* marker = control + (accepted ? 4 : 0);
    if (get_u32(marker) != kProofRefusal || marker[4] > 5 || marker[5] > 8 ||
        (marker[4] == 0) != (marker[5] == 0)) return write_error;
    return OA_IPC_PROOF_UNAVAILABLE;
}
oa_ipc_status open_for(const std::string& endpoint, SessionClock::time_point deadline, oa_ipc_cancellation* cancellation,
    const oa_ipc_server_expectation* expectation, oa_ipc_connection** out) {
#ifdef ABSTRACTION_IPC_TEST_HOOKS
    if (abstraction::ipc_internal::session_test_open)
        return abstraction::ipc_internal::session_test_open(endpoint, deadline, cancellation, expectation, out);
#endif
    return open_stream(endpoint, deadline, cancellation, expectation, out);
}
oa_ipc_status write_request(oa_ipc_connection* c, uint32_t flags, const void* frame,
    size_t length, size_t* sent) {
    std::vector<unsigned char> request(4 + length);
    put_u32(request.data(), flags | static_cast<uint32_t>(length));
    if (length) std::memcpy(request.data() + 4, frame, length);
    size_t moved = 0;
    const auto status = write_all(c, request.data(), request.size(), &moved);
    *sent = moved > 4 ? std::min(moved - 4, length) : 0;
    return status == OA_IPC_OK ? status : refusal_after_write_error(c, status);
}

oa_ipc_status single_call(const std::string& endpoint, SessionClock::time_point deadline, oa_ipc_cancellation* cancellation,
    const oa_ipc_server_expectation* expectation, const unsigned char* frame, size_t frame_length, uint32_t max_reply,
    bool one_way, oa_ipc_reply** reply, size_t* sent, bool report_open_failure = false) {
    Owned c;
    auto status = open_for(endpoint, deadline, cancellation, expectation, &c.c);
    if (status != OA_IPC_OK)
        return report_open_failure && status == OA_IPC_IO_ERROR ? OA_IPC_OPEN_IO_ERROR : status;
    status = write_request(c.c, 0, frame, frame_length, sent);
    if (status != OA_IPC_OK) return status;
    return finish_single(c.c, max_reply, one_way, reply);
}

oa_ipc_status write_budgeted_request(oa_ipc_connection* c, uint32_t flags, const void* frame, size_t length,
    SessionClock::time_point deadline, oa_ipc_retime_fn retime, void* context, size_t* sent) {
    const void* original = frame;
    const size_t original_length = length;
    if (deadline != abstraction::local_stream::no_deadline && (c->capabilities & kCapabilityTimeout)) {
        if (!c->stream.check_budget()) return status(c);
        const auto verified = checked_status(c);
        if (verified != OA_IPC_OK) return verified;
        const auto rebuilt = retime(context, remaining_ms(deadline), &frame, &length);
        if (rebuilt != OA_IPC_OK) return rebuilt;
        if ((!frame && length) || length >= kLengthMask) return OA_IPC_INVALID_ARGUMENT;
    }
    return write_request(c, flags, frame, length, sent);
}


#ifdef __APPLE__
oa_ipc_status xpc_status(oa_xpc_status value) {
    switch (value) {
    case OA_XPC_OK: return OA_IPC_OK;
    case OA_XPC_CLOSED: return OA_IPC_DISCONNECTED;
    case OA_XPC_TIMEOUT: return OA_IPC_TIMEOUT;
    case OA_XPC_CANCELLED: return OA_IPC_CANCELLED;
    case OA_XPC_INVALID_ARGUMENT: return OA_IPC_INVALID_ARGUMENT;
    case OA_XPC_UNTRUSTED: return OA_IPC_UNTRUSTED;
    case OA_XPC_UNAVAILABLE: return OA_IPC_PROOF_UNAVAILABLE;
    case OA_XPC_CALLER_PROOF_UNMET: return OA_IPC_PROOF_UNAVAILABLE;
    case OA_XPC_TOO_LARGE: return OA_IPC_TOO_LARGE;
    default: return OA_IPC_IO_ERROR;
    }
}

using XpcClient = std::unique_ptr<oa_xpc_client, decltype(&oa_xpc_client_free)>;
// Opens an authenticated XPC client for one call; the shared core
// authenticates the runtime before sending any frame.
oa_ipc_status xpc_open(const std::string& endpoint, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation, uint32_t max_reply,
    XpcClient* client, uint64_t* native_deadline) {
    if (!expectation) return OA_IPC_UNTRUSTED;
    if (endpoint.size() == 4) return OA_IPC_INVALID_ARGUMENT;
    uint32_t uid = 0;
    for (size_t i = 0; i < expectation->principal_length; ++i) {
        const unsigned char ch = expectation->principal[i];
        if (ch < '0' || ch > '9' || uid > (UINT32_MAX - (ch - '0')) / 10)
            return OA_IPC_INVALID_ARGUMENT;
        uid = uid * 10 + (ch - '0');
    }
    if (cancellation && cancellation->state->requested()) return OA_IPC_CANCELLED;
    const auto ms = remaining_ms(deadline);
    if (!ms) return OA_IPC_TIMEOUT;
    *native_deadline = ms == OA_IPC_NO_BUDGET ? 0 : oa_xpc_now_ns() + uint64_t(ms) * 1000000;
    const std::string program(expectation->program, expectation->program_length);
    oa_xpc_client* raw = nullptr;
    // A runtime expectation also requires OA's Developer ID team.
    const bool publisher = expectation->version == 2 && expectation->require_runtime_signer;
    if (publisher && !abstraction::ipc_internal::runtime_signer::apple_team[0]) {
        std::fprintf(stderr, "abstraction_ipc: this library was built without OA_APPLE_TEAM; "
                             "it accepts no macOS runtime as OA's\n");
        return OA_IPC_UNTRUSTED;
    }
    auto result = publisher
        ? oa_xpc_client_open_requiring(endpoint.c_str() + 4, program.c_str(),
              abstraction::ipc_internal::runtime_signer::apple_requirement().c_str(), uid,
              max_reply, *native_deadline, cancellation ? cancellation->xpc : nullptr, &raw, nullptr, 0)
        : oa_xpc_client_open(endpoint.c_str() + 4, program.c_str(), uid,
              max_reply, *native_deadline, cancellation ? cancellation->xpc : nullptr, &raw, nullptr, 0);
    client->reset(raw);
    return xpc_status(result);
}
// An XPC answer as the call's outcome; bytes are freed here.
oa_ipc_status xpc_outcome(oa_xpc_status result, void* bytes, size_t size, uint32_t max_reply, bool one_way,
    oa_ipc_reply** reply) {
    std::unique_ptr<void, decltype(&oa_xpc_bytes_free)> owned(bytes, oa_xpc_bytes_free);
    if (result != OA_XPC_OK) return xpc_status(result);
    if (size > max_reply || (size && !bytes)) return OA_IPC_IO_ERROR;
    if (!one_way) {
        auto out = std::make_unique<oa_ipc_reply>();
        if (size) out->bytes.assign(static_cast<const unsigned char*>(bytes), static_cast<const unsigned char*>(bytes) + size);
        *reply = out.release();
    }
    return OA_IPC_OK;
}
oa_ipc_status xpc_call(const std::string& endpoint, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const void* frame, size_t length, uint32_t max_reply, bool one_way,
    oa_ipc_reply** reply, size_t* sent) {
    XpcClient client(nullptr, oa_xpc_client_free);
    uint64_t native_deadline = 0;
    const auto opened = xpc_open(endpoint, deadline, cancellation, expectation, max_reply, &client, &native_deadline);
    if (opened != OA_IPC_OK) return opened;
    void* bytes = nullptr;
    size_t size = 0;
    uint8_t proof_attribute = 0, proof_required = 0;
    const auto result = oa_xpc_client_call(client.get(), frame, length, one_way ? 1 : 0,
        native_deadline, cancellation ? cancellation->xpc : nullptr, sent, &bytes, &size,
        &proof_attribute, &proof_required);
    return xpc_outcome(result, bytes, size, max_reply, one_way, reply);
}
#endif
}}  // namespace abstraction::ipc_core
using namespace abstraction::ipc_core;

namespace {
// A request past one frame in hand, sent in parts through the stepwise call.
// BUSY means nothing of it ran: it goes again, at most kSessionAttempts times,
// within the call's budget, as Go's client repeats it.
oa_ipc_status parts_once(const char* endpoint, size_t length, abstraction::local_stream::Deadline deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_reply** reply, size_t* sent);
oa_ipc_status whole_in_parts(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_reply** reply, size_t* sent) {
    const auto deadline = call_deadline(timeout_ms);
    oa_ipc_status status = OA_IPC_BUSY;
    for (int attempt = 0; status == OA_IPC_BUSY && attempt < kSessionAttempts; ++attempt)
        status = parts_once(endpoint, length, deadline, cancellation, expectation, frame, frame_length, max_reply,
            flags, reply, sent);
    return status;
}
oa_ipc_status parts_once(const char* endpoint, size_t length, abstraction::local_stream::Deadline deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_reply** reply, size_t* sent) {
    oa_ipc_call* raw = nullptr;
    const auto ms = remaining_ms(deadline);
    if (!ms) return OA_IPC_TIMEOUT;
    auto status = oa_ipc_call_begin(endpoint, length, ms, cancellation, expectation, frame_length,
        max_reply, flags, &raw);
    std::unique_ptr<oa_ipc_call, decltype(&oa_ipc_call_release)> call(raw, oa_ipc_call_release);
    size_t at = 0;
    for (uint8_t answered = 0; status == OA_IPC_OK && !answered && frame_length - at > kPartBytes; at += kPartBytes)
        status = oa_ipc_call_part(raw, frame + at, kPartBytes, &answered);
    if (status != OA_IPC_OK) {
        *sent = at > kPartBytes ? at - kPartBytes : 0;  // the parts sent whole
        return status;
    }
    return oa_ipc_call_end(raw, frame + at, std::min(frame_length - at, kPartBytes), reply, sent);
}
// A receiver that refuses a request for its size dispatched none of it, so a
// call that wrote the request still reports zero bytes.
oa_ipc_status undispatched(oa_ipc_status status, size_t* sent) {
    if (status == OA_IPC_TOO_LARGE || status == OA_IPC_BUSY) *sent = 0;
    return status;
}
oa_ipc_status session_call(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const void* frame_bytes, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_reply** reply, size_t* sent) {
    if (reply) *reply = nullptr;
    if (sent) *sent = 0;
    // A continued request past one frame travels as parts (IPC-S13), with no
    // length ceiling; one of at most one frame is an ordinary request.
    const bool continued = (flags & OA_IPC_CALL_CONTINUED) && frame_length > kPartBytes;
    if (!endpoint || !length || !reply || !sent || (!frame_bytes && frame_length) ||
        (frame_length > kLengthMask && !continued) ||
        (flags & ~uint32_t(OA_IPC_CALL_ONE_WAY | OA_IPC_CALL_SINGLE_EXCHANGE | OA_IPC_CALL_REPORT_OPEN_FAILURE |
            OA_IPC_CALL_CONTINUED)) ||
        (expectation && !abstraction::ipc_internal::ServerGuard::valid_input(expectation)))
        return OA_IPC_INVALID_ARGUMENT;
    if (continued) return whole_in_parts(endpoint, length, timeout_ms, cancellation, expectation,
        static_cast<const unsigned char*>(frame_bytes), frame_length, max_reply, flags, reply, sent);
    const auto deadline = call_deadline(timeout_ms);
    try {
        const std::string path(endpoint, length);
        if (path.find('\0') != std::string::npos) return OA_IPC_INVALID_ARGUMENT;
        const auto* frame = static_cast<const unsigned char*>(frame_bytes);
        const bool one_way = (flags & OA_IPC_CALL_ONE_WAY) != 0;
        bool initial_open = (flags & OA_IPC_CALL_REPORT_OPEN_FAILURE) != 0;
        const auto key = pool_key(path, expectation);
        if (path.compare(0, 4, "xpc:") == 0) {
#ifdef __APPLE__
            return xpc_call(path, deadline, cancellation, expectation, frame,
                frame_length, max_reply, one_way, reply, sent);
#else
            return OA_IPC_PROOF_UNAVAILABLE;
#endif
        }
        if (flags & OA_IPC_CALL_SINGLE_EXCHANGE)
            return single_call(path, deadline, cancellation, expectation, frame, frame_length, max_reply, one_way, reply, sent, initial_open);
#if defined(_WIN32) || defined(__linux__)
        {
            oa_ipc_status served = OA_IPC_OK;
            if (!is_single(key, SessionClock::now()) &&
                served_on_channel(path, key, deadline, cancellation, expectation, frame, frame_length, max_reply,
                    one_way, nullptr, nullptr, initial_open, reply, sent, &served))
                return served;
        }
#endif
        // A session request never declares the ceiling length: that header
        // is the session hello (IPC-S6).
        if (is_single(key, SessionClock::now()) || frame_length >= kLengthMask)
            return single_call(path, deadline, cancellation, expectation, frame, frame_length, max_reply, one_way, reply, sent, initial_open);
        const uint32_t request_flags = kSessionFlag | (one_way ? kOneWayFlag : 0);
        const uint32_t request_header = request_flags | static_cast<uint32_t>(frame_length);
        auto state = cancellation ? cancellation->state : std::shared_ptr<abstraction::local_stream::Cancellation>{};
        for (int attempt = 0; attempt < kSessionAttempts; ++attempt) {
            Owned c;
            c.c = take(key);
            const bool fresh = c.c == nullptr;
            unsigned char header[4];
            size_t moved = 0, got = 0;
            oa_ipc_status status;
            if (fresh) {
                if ((status = open_for(path, deadline, cancellation, expectation, &c.c)) != OA_IPC_OK)
                    return initial_open && status == OA_IPC_IO_ERROR ? OA_IPC_OPEN_IO_ERROR : status;
                put_u32(header, request_header);
                initial_open = false; // Before the first protocol write attempt.
                if ((status = write_all(c.c, header, 4, &moved)) != OA_IPC_OK)
                    return refusal_after_write_error(c.c, status, true);
                status = read_exact(c.c, header, 4, &got);
                if (status != OA_IPC_OK) {
                    if (got == 0 && (status == OA_IPC_DISCONNECTED || status == OA_IPC_IO_ERROR)) {
                        // Closed before answering and before any body: a server
                        // built before sessions. Serve the call once, anew.
                        mark_single(key);
                        return single_call(path, deadline, cancellation, expectation, frame, frame_length, max_reply, one_way, reply, sent);
                    }
                    return status;
                }
                const uint32_t answer = get_u32(header);
                if (is_refusal(answer)) return read_refusal(c.c, answer);
                if (answer == kSessionClosing) continue;
                if (answer == kSessionDecline || answer == kSessionUnsupported) {
                    if (answer == kSessionUnsupported) mark_single(key);
                    status = write_all(c.c, frame, frame_length, &moved);
                    *sent = moved;
                    if (status != OA_IPC_OK) return refusal_after_write_error(c.c, status);
                    return finish_single(c.c, max_reply, one_way, reply);
                }
                if (answer != kSessionAccept) return OA_IPC_IO_ERROR;
                status = write_all(c.c, frame, frame_length, &moved);
                *sent = moved;
                if (status != OA_IPC_OK) return refusal_after_write_error(c.c, status);
            } else {
                initial_open = false; // A reused connection has no initial open.
                c.c->stream.rearm(deadline, state);
                // A failed write is never a replay invitation, even if
                // the peer sends no bytes back.
                status = write_request(c.c, request_flags, frame, frame_length, sent);
                if (status != OA_IPC_OK) return status;
            }
            if ((status = read_exact(c.c, header, 4, &got)) != OA_IPC_OK) return status;
            const uint32_t answer = get_u32(header);
            if (is_refusal(answer)) return read_refusal(c.c, answer);
            if (answer == kSessionClosing) { *sent = 0; continue; }
            if (answer & kOneWayFlag) return OA_IPC_IO_ERROR;
            const uint32_t reply_length = answer & kLengthMask;
            const bool keep = (answer & kSessionFlag) != 0;
            if (one_way) {
                if (reply_length != 0) return OA_IPC_IO_ERROR;
            } else {
                if (reply_length > max_reply) return OA_IPC_INVALID_ARGUMENT;
                auto out = std::make_unique<oa_ipc_reply>();
                out->bytes.resize(reply_length);
                if (reply_length && (status = read_exact(c.c, out->bytes.data(), reply_length, &got)) != OA_IPC_OK) return status;
                *reply = out.release();
            }
            if (keep && !(state && state->requested())) put(key, c.release());
            return OA_IPC_OK;
        }
        return OA_IPC_IO_ERROR;
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
oa_ipc_status session_call_timed(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const void* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_retime_fn retime, void* retime_context, oa_ipc_reply** reply, size_t* sent) {
    // A continued request past one frame is never retimed: the callback would
    // build a second copy of it.
    if (!retime || (flags & (OA_IPC_CALL_ONE_WAY | OA_IPC_CALL_SINGLE_EXCHANGE)) || frame_length >= kLengthMask ||
        ((flags & OA_IPC_CALL_CONTINUED) && frame_length > kPartBytes) ||
        (endpoint && length >= 4 && std::memcmp(endpoint, "xpc:", 4) == 0))
        return session_call(endpoint, length, timeout_ms, cancellation, expectation,
            frame, frame_length, max_reply, flags, reply, sent);
    if (reply) *reply = nullptr;
    if (sent) *sent = 0;
    if (!endpoint || !length || !reply || !sent || (!frame && frame_length) ||
        (flags & ~uint32_t(OA_IPC_CALL_REPORT_OPEN_FAILURE | OA_IPC_CALL_CONTINUED)) ||
        (expectation && !abstraction::ipc_internal::ServerGuard::valid_input(expectation)))
        return OA_IPC_INVALID_ARGUMENT;
    const auto deadline = call_deadline(timeout_ms);
    try {
        const std::string path(endpoint, length);
        if (path.find('\0') != std::string::npos) return OA_IPC_INVALID_ARGUMENT;
        const auto key = pool_key(path, expectation);
        const auto original = static_cast<const unsigned char*>(frame);
#if defined(_WIN32) || defined(__linux__)
        {
            oa_ipc_status served = OA_IPC_OK;
            if (!is_single(key, SessionClock::now()) &&
                served_on_channel(path, key, deadline, cancellation, expectation, original, frame_length, max_reply,
                    false, retime, retime_context, (flags & OA_IPC_CALL_REPORT_OPEN_FAILURE) != 0, reply, sent, &served))
                return served;
        }
#endif
        auto state = cancellation ? cancellation->state : std::shared_ptr<abstraction::local_stream::Cancellation>{};
        bool initial_open = (flags & OA_IPC_CALL_REPORT_OPEN_FAILURE) != 0;
        bool reopen_plain = false;
        for (int attempt = 0; attempt < kSessionAttempts; ++attempt) {
            const auto mode = reopen_plain ? TimedPeerMode::plain : timed_mode(key);
            if (mode == TimedPeerMode::single)
                return single_call(path, deadline, cancellation, expectation, original, frame_length,
                    max_reply, false, reply, sent, initial_open);
            Owned c;
            c.c = reopen_plain ? nullptr : take(key, true, mode == TimedPeerMode::probe);
            reopen_plain = false;
            unsigned char header[4];
            size_t moved = 0, got = 0;
            oa_ipc_status status;
            const bool fresh = c.c == nullptr;
            if (fresh) {
                if ((status = open_for(path, deadline, cancellation, expectation, &c.c)) != OA_IPC_OK)
                    return initial_open && status == OA_IPC_IO_ERROR ? OA_IPC_OPEN_IO_ERROR : status;
                c.c->timed_session = true;
                const bool hello = mode == TimedPeerMode::probe;
                put_u32(header, hello ? kSessionHello : kSessionFlag | static_cast<uint32_t>(frame_length));
                initial_open = false;
                if ((status = write_all(c.c, header, 4, &moved)) != OA_IPC_OK)
                    return refusal_after_write_error(c.c, status, true);
                status = read_exact(c.c, header, 4, &got);
                const auto answer = status == OA_IPC_OK ? get_u32(header) : 0;
                const bool closed_before_answer = got == 0 && (status == OA_IPC_DISCONNECTED || status == OA_IPC_IO_ERROR);
                const bool old_answer = status == OA_IPC_OK &&
                    (answer == kSessionAccept || answer == kSessionDecline || answer == kSessionUnsupported);
                if (hello && (closed_before_answer || old_answer)) {
                    // This connection has not carried request bytes. A new
                    // connection starts the ordinary session for this call.
                    remember_timed_peer(key, TimedPeerMode::plain);
                    reopen_plain = true;
                    --attempt;
                    continue;
                }
                if (status != OA_IPC_OK) {
                    if (!closed_before_answer) return status;
                    remember_timed_peer(key, TimedPeerMode::single);
                    return single_call(path, deadline, cancellation, expectation, original, frame_length,
                        max_reply, false, reply, sent);
                }
                if (is_refusal(answer)) return read_refusal(c.c, answer);
                if (answer == kSessionClosing) continue;
                if (hello) {
                    const auto tag = answer & kHelloTags;
                    c.c->capabilities = answer & kHelloCapabilities;
                    if (tag == kHelloDecline || tag == kHelloSingle) {
                        if (tag == kHelloSingle && !(c.c->capabilities & kCapabilityTimeout))
                            remember_timed_peer(key, TimedPeerMode::single);
                        status = write_budgeted_request(c.c, 0, frame, frame_length, deadline, retime, retime_context, sent);
                        return status == OA_IPC_OK ? finish_single(c.c, max_reply, false, reply) : status;
                    }
                    if (tag != kHelloAccept) return OA_IPC_IO_ERROR;
                    c.c->hello_answered = true;
                } else {
                    if (!old_answer) return OA_IPC_IO_ERROR;
                    if (answer == kSessionUnsupported) remember_timed_peer(key, TimedPeerMode::single);
                    status = write_all(c.c, original, frame_length, &moved);
                    *sent = moved;
                    if (status != OA_IPC_OK) return refusal_after_write_error(c.c, status);
                    if (answer != kSessionAccept) return finish_single(c.c, max_reply, false, reply);
                }
            } else {
                initial_open = false;
                c.c->stream.rearm(deadline, state);
            }
            if (!fresh || c.c->hello_answered) {
                status = write_budgeted_request(c.c, kSessionFlag, frame, frame_length, deadline, retime, retime_context, sent);
                if (status != OA_IPC_OK) return status;
            }
            if ((status = read_exact(c.c, header, 4, &got)) != OA_IPC_OK) return status;
            const auto answer = get_u32(header);
            if (is_refusal(answer)) return read_refusal(c.c, answer);
            if (answer == kSessionClosing) { *sent = 0; continue; }
            if (answer & kOneWayFlag) return OA_IPC_IO_ERROR;
            const auto reply_length = answer & kLengthMask;
            if (reply_length > max_reply) return OA_IPC_INVALID_ARGUMENT;
            auto out = std::make_unique<oa_ipc_reply>();
            out->bytes.resize(reply_length);
            if (reply_length && (status = read_exact(c.c, out->bytes.data(), reply_length, &got)) != OA_IPC_OK) return status;
            if ((answer & kSessionFlag) && !(state && state->requested())) {
                put(key, c.c);
                c.release();
            }
            *reply = out.release();
            return OA_IPC_OK;
        }
        return OA_IPC_IO_ERROR;
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
}  // namespace

extern "C" {
oa_ipc_status oa_ipc_session_call(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const void* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_reply** reply, size_t* sent) {
    return undispatched(session_call(endpoint, length, timeout_ms, cancellation, expectation,
        frame, frame_length, max_reply, flags, reply, sent), sent);
}
oa_ipc_status oa_ipc_session_call_timed(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const void* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_retime_fn retime, void* retime_context, oa_ipc_reply** reply, size_t* sent) {
    return undispatched(session_call_timed(endpoint, length, timeout_ms, cancellation, expectation,
        frame, frame_length, max_reply, flags, retime, retime_context, reply, sent), sent);
}

}  // extern "C"
// A request in parts, handed over part by part: on a channel, or on macOS an
// XPC session whose messages carry the call's request token.
struct oa_ipc_call {
    uint32_t max_reply;
    bool one_way;
    // One function at a time, and nothing after the end: misuse is an error.
    std::atomic<bool> busy{false};
    bool ended = false;
#if defined(_WIN32) || defined(__linux__)
    ChannelParts* channel = nullptr;
    ~oa_ipc_call() { parts_release(channel); }
#elif defined(__APPLE__)
    XpcClient xpc{nullptr, oa_xpc_client_free};
    uint64_t deadline = 0;
    oa_xpc_cancel* cancel = nullptr;
    char token[17];
    oa_ipc_status answer = OA_IPC_OK;  // an answer to a part, kept for end
    oa_ipc_reply* reply = nullptr;
    size_t sent = 0;
    bool answered = false;
    ~oa_ipc_call() { oa_ipc_reply_release(reply); }
#endif
};
// A step's hold on its call: taken unless another step holds it.
struct CallTurn {
    oa_ipc_call* call;
    bool taken;
    explicit CallTurn(oa_ipc_call* c) : call(c), taken(!c->busy.exchange(true)) {}
    ~CallTurn() { if (taken) call->busy = false; }
};
extern "C" {
oa_ipc_status oa_ipc_call_begin(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation, size_t frame_length,
    uint32_t max_reply, uint32_t flags, oa_ipc_call** out) {
    if (!out || (*out = nullptr, !endpoint) || !length || frame_length <= kPartBytes ||
        (flags & ~uint32_t(OA_IPC_CALL_ONE_WAY | OA_IPC_CALL_SINGLE_EXCHANGE | OA_IPC_CALL_REPORT_OPEN_FAILURE |
            OA_IPC_CALL_CONTINUED)) ||
        (expectation && !abstraction::ipc_internal::ServerGuard::valid_input(expectation)))
        return OA_IPC_INVALID_ARGUMENT;
    try {
        const std::string path(endpoint, length);
        if (path.find('\0') != std::string::npos) return OA_IPC_INVALID_ARGUMENT;
        auto call = std::make_unique<oa_ipc_call>();
        call->max_reply = max_reply, call->one_way = (flags & OA_IPC_CALL_ONE_WAY) != 0;
        oa_ipc_status status = OA_IPC_TOO_LARGE;
        if (path.compare(0, 4, "xpc:") == 0) {
#ifdef __APPLE__
            status = xpc_open(path, call_deadline(timeout_ms), cancellation, expectation, max_reply, &call->xpc, &call->deadline);
            // A server whose bootstrap answer takes no parts gets nothing.
            if (status == OA_IPC_OK && !(oa_xpc_client_capabilities(call->xpc.get()) & kCapabilityContinued)) status = OA_IPC_TOO_LARGE;
            call->cancel = cancellation ? cancellation->xpc : nullptr;
            oa_xpc_request_token(call->token);
#else
            status = OA_IPC_PROOF_UNAVAILABLE;
#endif
        } else {
#if defined(_WIN32) || defined(__linux__)
            // With sessions or without, parts travel on the endpoint's channel.
            status = parts_begin(path, pool_key(path, expectation), call_deadline(timeout_ms), cancellation, expectation,
                frame_length, max_reply, call->one_way, (flags & OA_IPC_CALL_REPORT_OPEN_FAILURE) != 0, &call->channel);
#endif
        }
        if (status == OA_IPC_OK) *out = call.release();
        return status;
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
oa_ipc_status oa_ipc_call_part(oa_ipc_call* call, const void* part, size_t length, uint8_t* answered) {
    if (!call || !part || length != kPartBytes || !answered) return OA_IPC_INVALID_ARGUMENT;
    *answered = 0;
    CallTurn turn(call);
    if (!turn.taken || call->ended) return OA_IPC_INVALID_ARGUMENT;
    try {
#if defined(_WIN32) || defined(__linux__)
        bool done = false;
        const auto status = parts_send(call->channel, static_cast<const unsigned char*>(part), length, false, &done);
        *answered = done;
        return status;
#elif defined(__APPLE__)
        if (call->answered) {
            *answered = 1;
            return OA_IPC_OK;
        }
        void* bytes = nullptr;
        size_t size = 0;
        uint8_t proof_attribute = 0, proof_required = 0;
        const auto result = oa_xpc_client_send_part(call->xpc.get(), call->token, part, length, call->one_way ? 1 : 0,
            call->deadline, call->cancel, answered, &bytes, &size, &proof_attribute, &proof_required);
        if (result == OA_XPC_OK && !*answered) call->sent += length;
        if (result != OA_XPC_OK || !*answered) return xpc_outcome(result, bytes, size, call->max_reply, true, nullptr);
        call->answered = true;
        call->answer = xpc_outcome(result, bytes, size, call->max_reply, call->one_way, &call->reply);
        return OA_IPC_OK;
#else
        return OA_IPC_PROOF_UNAVAILABLE;
#endif
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
oa_ipc_status oa_ipc_call_end(oa_ipc_call* call, const void* last, size_t length, oa_ipc_reply** reply, size_t* sent) {
    if (reply) *reply = nullptr;
    if (sent) *sent = 0;
    if (!call || !reply || !sent || (!last && length) || length > kPartBytes) return OA_IPC_INVALID_ARGUMENT;
    CallTurn turn(call);
    if (!turn.taken || call->ended) return OA_IPC_INVALID_ARGUMENT;
    call->ended = true;
    try {
#if defined(_WIN32) || defined(__linux__)
        return undispatched(parts_end(call->channel, static_cast<const unsigned char*>(last), length, reply, sent), sent);
#elif defined(__APPLE__)
        *sent = call->sent;
        if (call->answered) {
            *reply = call->reply;
            call->reply = nullptr;
            return undispatched(call->answer, sent);
        }
        void* bytes = nullptr;
        size_t size = 0, size_sent = 0;
        uint8_t proof_attribute = 0, proof_required = 0;
        const auto result = oa_xpc_client_end_parts(call->xpc.get(), call->token, last, length, call->one_way ? 1 : 0,
            call->deadline, call->cancel, &size_sent, &bytes, &size, &proof_attribute, &proof_required);
        *sent += size_sent;
        return undispatched(xpc_outcome(result, bytes, size, call->max_reply, call->one_way, reply), sent);
#else
        return OA_IPC_PROOF_UNAVAILABLE;
#endif
    } catch (const std::bad_alloc&) { return OA_IPC_NO_MEMORY; }
      catch (...) { return OA_IPC_INTERNAL_ERROR; }
}
void oa_ipc_call_release(oa_ipc_call* call) { delete call; }

const unsigned char* oa_ipc_reply_data(const oa_ipc_reply* r, size_t* length) {
    if (length) *length = r ? r->bytes.size() : 0;
    return r && !r->bytes.empty() ? r->bytes.data() : nullptr;
}
void oa_ipc_reply_release(oa_ipc_reply* r) { delete r; }
}
