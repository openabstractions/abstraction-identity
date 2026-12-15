#pragma once
// The receiving side of OA IPC inside an engine (decisions/RULINGS-2026-11-24-
// backlog-batch.md, 47.15 and 47.16; designs/0.9.0/engine-adoption.md 3.2).
// It is admitted only in the engine profile: it serves one kernel-proved
// peer, the launcher, on one listening AF_UNIX socket the launcher created
// and passed as the argument oa-endpoint:<N>. It opens no socket of its own.
//
// The wire is abstraction-ipc IPC-F1..F4 and IPC-S1..S4 as Go's
// abstraction-identity/listen serves it (FRAMING.md). The launcher's process
// id is read once at start from the parent. Each connection's peer id comes
// from the kernel (SIO_AF_UNIX_GETPEERPID, SO_PEERCRED, LOCAL_PEERPID) as it
// is accepted. Any other peer takes none of the launcher's connection slots:
// at most max_refusals of them wait at most one second for their request
// header, receive the IPC-P3 refusal control before the body, and never
// reach a handler. Past that bound they are closed at once.
//
// Frames go to the caller's functions, one thread per connection. The
// functions must be safe to call from several threads at once.
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <afunix.h>
#include <windows.h>
#include <tlhelp32.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#ifndef SIO_AF_UNIX_GETPEERPID
#define SIO_AF_UNIX_GETPEERPID _WSAIOR(IOC_VENDOR, 256)
#endif
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif
#include <abstraction/ipc/frame.hpp>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

namespace abstraction { namespace ipc {

class ReceiverError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Bounds of one Receiver. Zero values select the defaults.
struct ReceiverOptions {
    std::uint32_t max_frame = kDefaultMaxFrame;                        // IPC-F1, each direction
    // max_request is the largest request this endpoint accepts, stated to every
    // client in its capability answer (framing.thrift capability_request_shift).
    // Zero states nothing and requests keep max_frame. A size above
    // kDefaultMaxFrame is rounded down to a power of two and bounded by
    // kMaxRequestFrame.
    std::uint32_t max_request = 0;
    std::chrono::milliseconds call_budget{kIoIdleMs};                // I/O ends after this long without a byte
    std::chrono::milliseconds idle{30000};                           // IPC-S4
    std::chrono::milliseconds max_age{300000};                       // IPC-S4, at most five minutes
    unsigned max_sessions = 64;                                      // IPC-S4
    unsigned max_connections = 128;                                  // the launcher's connection threads
    unsigned max_refusals = 4;                                       // other peers' connections being refused
    std::function<void(const std::string&)> log;                     // optional diagnostics
    // What this endpoint's dispatchers read beyond the base envelope, answered
    // to a client's session hello (IPC-S6): kCapabilityTimeout when every
    // exchange goes to a generated dispatcher that reads timeout_ms.
    std::uint32_t capabilities = 0;
};

// The capability a dispatcher that reads the envelope's timeout_ms advertises.
constexpr std::uint32_t kCapabilityTimeout = 1;

// exchange answers a request frame; one_way takes a one-way session frame.
// watched, when set, answers in place of exchange and is given a flag the
// receiver sets when the caller's connection closes while it runs; pass it to
// a generated dispatcher's exchange_frame(frame, &closed), whose handler reads
// it through call_context(). A handler that throws ends its connection
// without a reply.
struct ReceiverHandlers {
    std::function<std::string(std::string_view)> exchange;
    std::function<void(std::string_view)> one_way;
    std::function<std::string(std::string_view, const std::atomic<bool>& closed)> watched;
};

namespace receiver_detail {
constexpr std::uint32_t kSession = 0x80000000u, kOneWay = 0x40000000u, kLength = kOneWay - 1,
    kDecline = 0, kClosing = 0xFFFFFFFFu;
// The session hello (IPC-S6) and the bit that marks an answer to it; the bits
// below that bit carry the capabilities.
constexpr std::uint32_t kHello = kSession | kLength, kHelloAnswered = 1u << 29, kCapabilityBits = kHelloAnswered - 1;
// The request-size capability bits and the refusal control (framing.thrift
// capability_request_shift, control_call_refused).
constexpr std::uint32_t kRequestShift = 8, kRequestMask = 0x1F00, kCallRefused = 0xFFFFFFFB;
constexpr std::uint32_t kRefusedTooLarge = 1, kRefusedBusy = 2;
// One caller holds at most 128 MiB of requests over kDefaultMaxFrame, and every
// caller together at most 256 MiB. The receiver serves the launcher alone,
// which is one caller.
constexpr std::uint64_t kCallerRequestBytes = 128ull << 20, kAllRequestBytes = 256ull << 20;
// request_capability is the capability bits that state max, rounded down to a
// power of two. A size not above kDefaultMaxFrame states nothing.
inline std::uint32_t request_capability(std::uint32_t max) {
    if (max <= kDefaultMaxFrame) return 0;
    max = std::min(max, kMaxRequestFrame);
    std::uint32_t n = 0;
    while ((std::uint64_t(1) << (n + 1)) <= max) ++n;
    return n << kRequestShift;
}
constexpr int kSliceMs = 100;
enum class Io { Ok, Closed, Timeout, Failed };
#ifdef _WIN32
using Socket = SOCKET;
const Socket kNoSocket = INVALID_SOCKET;
inline int error() { return ::WSAGetLastError(); }
inline bool again(int e) { return e == WSAEWOULDBLOCK || e == WSAEINTR; }
inline void close(Socket s) { ::closesocket(s); }
inline void shut_send(Socket s) { ::shutdown(s, SD_SEND); }
inline int poll_one(Socket s, short events, int ms) {
    WSAPOLLFD p{}; p.fd = s; p.events = events;
    return ::WSAPoll(&p, 1, ms);
}
inline long long receive(Socket s, char* b, std::size_t n) { return ::recv(s, b, static_cast<int>(std::min<std::size_t>(n, INT_MAX)), 0); }
inline long long transmit(Socket s, const char* b, std::size_t n) { return ::send(s, b, static_cast<int>(std::min<std::size_t>(n, INT_MAX)), 0); }
// The engine's own children inherit none of its sockets.
inline bool own(Socket s) {
    u_long on = 1;
    return ::SetHandleInformation(reinterpret_cast<HANDLE>(s), HANDLE_FLAG_INHERIT, 0) && ::ioctlsocket(s, FIONBIO, &on) == 0;
}
inline Socket accept_one(Socket l) { return ::accept(l, nullptr, nullptr); }
inline bool transient(int e) { return again(e) || e == WSAECONNRESET || e == WSAEMFILE || e == WSAENOBUFS; }
#else
using Socket = int;
const Socket kNoSocket = -1;
inline int error() { return errno; }
inline bool again(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINTR; }
inline void close(Socket s) { ::close(s); }
inline void shut_send(Socket s) { ::shutdown(s, SHUT_WR); }
inline int poll_one(Socket s, short events, int ms) {
    pollfd p{}; p.fd = s; p.events = events;
    return ::poll(&p, 1, ms);
}
inline long long receive(Socket s, char* b, std::size_t n) { return ::recv(s, b, n, 0); }
#ifdef MSG_NOSIGNAL
inline long long transmit(Socket s, const char* b, std::size_t n) { return ::send(s, b, n, MSG_NOSIGNAL); }
#else
inline long long transmit(Socket s, const char* b, std::size_t n) { return ::send(s, b, n, 0); }
#endif
inline bool own(Socket s) {
#ifdef SO_NOSIGPIPE
    int on = 1;
    if (::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on) != 0) return false;
#endif
    const int fd = ::fcntl(s, F_GETFD), fl = ::fcntl(s, F_GETFL);
    return fd >= 0 && fl >= 0 && ::fcntl(s, F_SETFD, fd | FD_CLOEXEC) == 0 && ::fcntl(s, F_SETFL, fl | O_NONBLOCK) == 0;
}
#ifdef __linux__
inline Socket accept_one(Socket l) { return ::accept4(l, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK); }
#else
inline Socket accept_one(Socket l) { return ::accept(l, nullptr, nullptr); }
#endif
inline bool transient(int e) {
    return again(e) || e == ECONNABORTED || e == EPROTO || e == EMFILE || e == ENFILE || e == ENOBUFS || e == ENOMEM;
}
#endif

// The process id the kernel recorded for the peer of an accepted connection.
inline bool peer_pid(Socket s, std::uint64_t& pid) {
#if defined(_WIN32)
    ULONG p = 0; DWORD returned = 0;
    if (::WSAIoctl(s, SIO_AF_UNIX_GETPEERPID, nullptr, 0, &p, sizeof p, &returned, nullptr, nullptr) != 0) return false;
    pid = p;
#elif defined(__linux__)
    ucred c{}; socklen_t length = sizeof c;
    if (::getsockopt(s, SOL_SOCKET, SO_PEERCRED, &c, &length) != 0 || length != sizeof c || c.pid <= 0) return false;
    pid = static_cast<std::uint64_t>(c.pid);
#elif defined(__APPLE__)
    pid_t p = 0; socklen_t length = sizeof p;
    if (::getsockopt(s, SOL_LOCAL, LOCAL_PEERPID, &p, &length) != 0 || p <= 0) return false;
    pid = static_cast<std::uint64_t>(p);
#else
    (void)s; (void)pid;
    return false;
#endif
    return pid != 0;
}

// The launcher: this process's parent at start (ruling 47.16). On Windows
// the launcher hands this process a handle to itself, named by
// ABSTRACTION_LAUNCHER=oa-launcher:<H> (ruling 2026-11-28, amendment "the
// contained engine's launcher"; provider kit KIT-PK4). The handle must name
// the parent the process snapshot gives, a process older than this one; it
// is held for this process's lifetime, which keeps the id from reuse, and
// no other process is opened by id. An absent variable, a handle naming
// another process or a younger one is refused. Elsewhere the parent must
// still be the parent: a launcher that exited leaves this process
// reparented.
class Launcher {
public:
    Launcher() {
#ifdef _WIN32
        const DWORD self = ::GetCurrentProcessId();
        HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W e{}; e.dwSize = sizeof e;
            for (BOOL ok = ::Process32FirstW(snap, &e); ok; ok = ::Process32NextW(snap, &e))
                if (e.th32ProcessID == self) { pid_ = e.th32ParentProcessID; break; }
            ::CloseHandle(snap);
        }
        if (pid_ == 0) throw ReceiverError("receiver: the launcher's process id cannot be read");
        process_ = handed();
        // A refused handle is closed before the refusal: the constructor
        // that throws runs no destructor.
        const auto refuse = [this](const char* why) {
            ::CloseHandle(process_);
            process_ = nullptr;
            throw ReceiverError(why);
        };
        if (::GetProcessId(process_) != static_cast<DWORD>(pid_))
            refuse("receiver: the launcher handle names another process than this process's parent");
        FILETIME parent{}, own{}, unused1{}, unused2{}, unused3{};
        if (!::GetProcessTimes(process_, &parent, &unused1, &unused2, &unused3) ||
            !::GetProcessTimes(::GetCurrentProcess(), &own, &unused1, &unused2, &unused3)) {
            refuse("receiver: the launcher's start time cannot be read");
        }
        if (::CompareFileTime(&parent, &own) > 0) {
            refuse("receiver: the launcher handle names a process younger than this one");
        }
#else
        const pid_t parent = ::getppid();
        if (parent <= 1) throw ReceiverError("receiver: the launcher has exited");
        pid_ = static_cast<std::uint64_t>(parent);
#endif
    }
    ~Launcher() {
#ifdef _WIN32
        if (process_) ::CloseHandle(process_);
#endif
    }
    Launcher(const Launcher&) = delete;
    Launcher& operator=(const Launcher&) = delete;
    std::uint64_t pid() const { return pid_; }
    bool present() const {
#ifdef _WIN32
        return process_ != nullptr && ::WaitForSingleObject(process_, 0) == WAIT_TIMEOUT;
#else
        return static_cast<std::uint64_t>(::getppid()) == pid_;
#endif
    }

private:
#ifdef _WIN32
    // The handle ABSTRACTION_LAUNCHER names, oa-launcher:<H> with H in
    // canonical decimal, made not inheritable by this process's children.
    static HANDLE handed() {
        wchar_t value[64];
        const DWORD n = ::GetEnvironmentVariableW(L"ABSTRACTION_LAUNCHER", value, 64);
        const std::wstring_view prefix = L"oa-launcher:";
        if (n == 0 || n >= 64) throw ReceiverError("receiver: no launcher handle is named (ABSTRACTION_LAUNCHER)");
        const std::wstring_view v(value, n);
        if (v.substr(0, prefix.size()) != prefix) throw ReceiverError("receiver: ABSTRACTION_LAUNCHER is not oa-launcher:<H>");
        const auto digits = v.substr(prefix.size());
        if (digits.empty() || digits.size() > 20 || (digits.size() > 1 && digits[0] == L'0'))
            throw ReceiverError("receiver: ABSTRACTION_LAUNCHER is not oa-launcher:<H>");
        std::uint64_t h = 0;
        for (wchar_t c : digits) {
            if (c < L'0' || c > L'9') throw ReceiverError("receiver: ABSTRACTION_LAUNCHER is not oa-launcher:<H>");
            const auto digit = static_cast<std::uint64_t>(c - L'0');
            if (h > (UINT64_MAX - digit) / 10) throw ReceiverError("receiver: ABSTRACTION_LAUNCHER is not oa-launcher:<H>");
            h = h * 10 + digit;
        }
        HANDLE process = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(h));
        if (h == 0 || h > static_cast<std::uint64_t>(UINTPTR_MAX) || !::SetHandleInformation(process, HANDLE_FLAG_INHERIT, 0))
            throw ReceiverError("receiver: ABSTRACTION_LAUNCHER names no handle of this process");
        return process;
    }
#endif
    std::uint64_t pid_ = 0;
#ifdef _WIN32
    HANDLE process_ = nullptr;
#endif
};

// oa-endpoint:<N>, N in canonical decimal: the inherited listener.
inline Socket parse_endpoint(std::string_view argument) {
    constexpr std::string_view prefix = "oa-endpoint:";
    if (argument.substr(0, prefix.size()) != prefix) throw ReceiverError("receiver: the endpoint is not oa-endpoint:<N>");
    const auto digits = argument.substr(prefix.size());
    if (digits.empty() || digits.size() > 20 || (digits.size() > 1 && digits[0] == '0'))
        throw ReceiverError("receiver: the endpoint is not oa-endpoint:<N>");
    std::uint64_t value = 0;
    for (char c : digits) {
        if (c < '0' || c > '9') throw ReceiverError("receiver: the endpoint is not oa-endpoint:<N>");
        const auto digit = static_cast<std::uint64_t>(c - '0');
        if (value > (UINT64_MAX - digit) / 10) throw ReceiverError("receiver: the endpoint is not oa-endpoint:<N>");
        value = value * 10 + digit;
    }
#ifdef _WIN32
    if (value > static_cast<std::uint64_t>(SIZE_MAX) || static_cast<Socket>(value) == kNoSocket)
#else
    if (value > static_cast<std::uint64_t>(INT_MAX))
#endif
        throw ReceiverError("receiver: the endpoint is not oa-endpoint:<N>");
    return static_cast<Socket>(value);
}

// The inherited handle must be a listening AF_UNIX stream socket.
inline void check_listener(Socket s) {
    sockaddr_un local{};
#ifdef _WIN32
    int length = sizeof local, accepting = 0, type = 0, size = sizeof accepting, tsize = sizeof type;
    char* const a = reinterpret_cast<char*>(&accepting);
    char* const t = reinterpret_cast<char*>(&type);
#else
    socklen_t length = sizeof local, size = sizeof(int), tsize = sizeof(int);
    int accepting = 0, type = 0;
    int* const a = &accepting;
    int* const t = &type;
#endif
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&local), &length) != 0 || local.sun_family != AF_UNIX)
        throw ReceiverError("receiver: the inherited endpoint is not an AF_UNIX socket");
    if (::getsockopt(s, SOL_SOCKET, SO_TYPE, t, &tsize) != 0 || type != SOCK_STREAM)
        throw ReceiverError("receiver: the inherited endpoint is not a stream socket");
    if (::getsockopt(s, SOL_SOCKET, SO_ACCEPTCONN, a, &size) != 0 || !accepting)
        throw ReceiverError("receiver: the inherited endpoint is not listening");
}

inline void put32(char* out, std::uint32_t v) {
    out[0] = static_cast<char>(v >> 24); out[1] = static_cast<char>(v >> 16);
    out[2] = static_cast<char>(v >> 8); out[3] = static_cast<char>(v);
}
inline std::uint32_t get32(const char* in) {
    const auto* b = reinterpret_cast<const unsigned char*>(in);
    return (std::uint32_t(b[0]) << 24) | (std::uint32_t(b[1]) << 16) | (std::uint32_t(b[2]) << 8) | b[3];
}

struct Session {
    std::mutex mu;
    bool idle = false;
    std::atomic<bool> retiring{false};
    // A session a hello opened, still waiting for its first request, is
    // kept, as a session busy with its first request is (IPC-S6).
    bool fresh = false;
    std::chrono::steady_clock::time_point expires;
    bool expired() const { return std::chrono::steady_clock::now() >= expires; }
    // Asks the session to end; true when it was idle and ends with the marker.
    bool retire() {
        std::lock_guard<std::mutex> lock(mu);
        if (fresh || retiring.exchange(true)) return false;
        return idle;
    }
};
}  // namespace receiver_detail

class Receiver {
public:
    // endpoint is the argument oa-endpoint:<N>. Throws ReceiverError when it is
    // malformed, names no listening AF_UNIX socket, or the launcher is gone.
    explicit Receiver(std::string_view endpoint, ReceiverOptions options = {})
        : options_(normalized(std::move(options))), listener_(receiver_detail::parse_endpoint(endpoint)) {
#ifdef _WIN32
        WSADATA data;
        if (::WSAStartup(MAKEWORD(2, 2), &data) != 0) throw ReceiverError("receiver: WSAStartup failed");
#endif
        try {
            receiver_detail::check_listener(listener_);
            if (!receiver_detail::own(listener_)) throw ReceiverError("receiver: the inherited endpoint cannot be configured");
        } catch (...) {
#ifdef _WIN32
            ::WSACleanup();
#endif
            throw;
        }
    }
    ~Receiver() {
        receiver_detail::close(listener_);
#ifdef _WIN32
        ::WSACleanup();
#endif
    }
    Receiver(const Receiver&) = delete;
    Receiver& operator=(const Receiver&) = delete;

    // The launcher's process id, read at start.
    std::uint64_t launcher() const { return launcher_.pid(); }

    // Serves until stop() is called, then waits for every connection to end.
    // A listener that fails ends serving and throws ReceiverError.
    void serve(ReceiverHandlers handlers) {
        using namespace receiver_detail;
        if (!handlers.exchange && !handlers.watched) throw ReceiverError("receiver: no exchange handler");
        auto shared = std::make_shared<const ReceiverHandlers>(std::move(handlers));
        std::string failure;
        while (!stopping_) {
            const int ready = poll_one(listener_, POLLIN, kSliceMs);
            if (ready == 0 || (ready < 0 && again(error()))) continue;
            if (ready < 0) { failure = "receiver: waiting on the endpoint failed, error " + std::to_string(error()); break; }
            const Socket c = accept_one(listener_);
            if (c == kNoSocket) {
                const int e = error();
                if (transient(e)) { if (!again(e)) std::this_thread::sleep_for(std::chrono::milliseconds(kSliceMs)); continue; }
                failure = "receiver: accept failed, error " + std::to_string(e);
                break;
            }
            if (!own(c)) { close(c); continue; }
            // The peer is read before the connection takes a slot: another
            // process holds at most one of max_refusals, never the launcher's.
            std::uint64_t peer = 0;
            const bool launcher = peer_pid(c, peer) && peer == launcher_.pid() && launcher_.present();
            {
                std::lock_guard<std::mutex> lock(mu_);
                unsigned& count = launcher ? connections_ : refusals_;
                if (count >= (launcher ? options_.max_connections : options_.max_refusals)) {
                    close(c);
                    note(launcher ? "receiver: connection refused at the bound" : "receiver: closed peer " + std::to_string(peer) + " at the refusal bound");
                    continue;
                }
                ++count;
            }
            try {
                std::thread([this, c, shared, launcher, peer] {
                    if (launcher) connection(c, *shared);
                    else turn_away(c, peer);
                    ended(launcher);
                }).detach();
            } catch (...) {
                close(c);
                ended(launcher);
            }
        }
        stopping_ = true;
        std::unique_lock<std::mutex> lock(mu_);
        done_.wait(lock, [this] { return connections_ == 0 && refusals_ == 0; });
        if (!failure.empty()) throw ReceiverError(failure);
    }

    // Ends serving: idle sessions end with the closing marker, and serve()
    // returns once every handler call in progress has returned.
    void stop() { stopping_ = true; }

private:
    using Clock = std::chrono::steady_clock;
    using Socket = receiver_detail::Socket;
    using Io = receiver_detail::Io;
    using Session = receiver_detail::Session;

    static ReceiverOptions normalized(ReceiverOptions o) {
        using namespace std::chrono;
        if (o.max_frame == 0) o.max_frame = kDefaultMaxFrame;
        o.max_frame = std::min(o.max_frame, kWireMaxFrame);
        o.capabilities &= ~receiver_detail::kRequestMask;
        o.capabilities |= receiver_detail::request_capability(o.max_request);
        if (o.call_budget.count() <= 0) o.call_budget = milliseconds(kIoIdleMs);
        if (o.idle.count() <= 0) o.idle = seconds(30);
        if (o.max_age.count() <= 0 || o.max_age > minutes(5)) o.max_age = minutes(5);
        if (o.max_sessions == 0) o.max_sessions = 64;
        if (o.max_connections == 0) o.max_connections = 2 * o.max_sessions;
        if (o.max_refusals == 0) o.max_refusals = 4;
        return o;
    }

    void note(const std::string& line) const {
        if (!options_.log) return;
        try { options_.log(line); } catch (...) {}
    }
    void ended(bool launcher) {
        std::lock_guard<std::mutex> lock(mu_);
        --(launcher ? connections_ : refusals_);
        done_.notify_all();
    }

    // Waits until s is ready for events, the deadline passes or interrupted() holds.
    template <class Interrupt>
    Io wait(Socket s, short events, Clock::time_point deadline, Interrupt interrupted) const {
        using namespace receiver_detail;
        for (;;) {
            if (stopping_ || interrupted()) return Io::Closed;
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
            if (left <= 0) return Io::Timeout;
            const int ready = poll_one(s, events, static_cast<int>(std::min<long long>(left, kSliceMs)));
            if (ready > 0) return Io::Ok;
            if (ready < 0 && !again(error())) return Io::Failed;
        }
    }
    Io wait(Socket s, short events, Clock::time_point deadline) const {
        return wait(s, events, deadline, [] { return false; });
    }
    // Reads exactly n bytes; got counts them. Timeout only after idle without a byte.
    Io read(Socket s, char* out, std::size_t n, std::chrono::milliseconds idle, std::size_t& got) const {
        using namespace receiver_detail;
        got = 0;
        auto deadline = Clock::now() + idle;
        while (got < n) {
            const long long r = receive(s, out + got, n - got);
            if (r > 0) { got += static_cast<std::size_t>(r); deadline = Clock::now() + idle; continue; }
            if (r == 0) return Io::Closed;
            if (!again(error())) return Io::Failed;
            const Io w = wait(s, POLLIN, deadline);
            if (w != Io::Ok) return w;
        }
        return Io::Ok;
    }
    bool read_word(Socket s, std::uint32_t& word, std::chrono::milliseconds idle, std::size_t& got) const {
        char b[4]; if (read(s, b, 4, idle, got) != Io::Ok) return false;
        word = receiver_detail::get32(b);
        return true;
    }
    bool write(Socket s, const char* data, std::size_t n) const {
        using namespace receiver_detail;
        auto deadline = Clock::now() + options_.call_budget;
        while (n > 0) {
            const long long r = transmit(s, data, n);
            if (r > 0) { data += r; n -= static_cast<std::size_t>(r); deadline = Clock::now() + options_.call_budget; continue; }
            if (r < 0 && !again(error())) return false;
            if (wait(s, POLLOUT, deadline) != Io::Ok) return false;
        }
        return true;
    }
    bool write_word(Socket s, std::uint32_t word) const {
        char b[4];
        receiver_detail::put32(b, word);
        return write(s, b, 4);
    }
    bool write_frame(Socket s, std::uint32_t header, const std::string& body) const {
        std::string out(4 + body.size(), '\0');
        receiver_detail::put32(&out[0], header);
        std::copy(body.begin(), body.end(), out.begin() + 4);
        return write(s, out.data(), out.size());
    }
    // Ends the connection gracefully: no more output, then wait for the
    // peer's end, discarding at most discard bytes it still sends.
    void finish(Socket s, std::size_t discard, std::chrono::milliseconds within) const {
        using namespace receiver_detail;
        shut_send(s);
        const auto deadline = Clock::now() + within;
        char scratch[4096];
        std::size_t seen = 0;
        for (;;) {
            const long long r = receive(s, scratch, sizeof scratch);
            if (r == 0) break;
            if (r > 0) {
                seen += static_cast<std::size_t>(r);
                if (seen > discard) { note("receiver: bytes after the exchange"); break; }
                continue;
            }
            if (!again(error()) || wait(s, POLLIN, deadline) != Io::Ok) break;
        }
        close(s);
    }
    // IPC-P3: the control word, attribute 0 and level 0, then close. The
    // request body is never read; up to its declared length is discarded so
    // that closing does not reset the control on its way.
    void refuse(Socket s, std::uint32_t declared, std::uint64_t peer) const {
        static const char control[6] = {'\xFF', '\xFF', '\xFF', '\xFE', 0, 0};
        note("receiver: refused peer " + std::to_string(peer) + ", launcher " + std::to_string(launcher_.pid()));
        if (write(s, control, sizeof control)) finish(s, declared, std::chrono::seconds(1));
        else receiver_detail::close(s);
    }
    // read_body reads a request body. A body over kDefaultMaxFrame grows its
    // buffer as its bytes arrive: the declared size is never allocated up front.
    bool read_body(Socket s, std::uint32_t length, std::string& body) const {
        const auto deadline = options_.call_budget;
        if (length <= kDefaultMaxFrame) {
            body.assign(length, '\0');
            std::size_t got = 0;
            return length == 0 || read(s, &body[0], length, deadline, got) == Io::Ok;
        }
        body.assign(std::min<std::size_t>(length, kDefaultMaxFrame), '\0');
        std::size_t have = 0;
        while (have < length) {
            std::size_t got = 0;
            if (read(s, &body[have], std::min<std::size_t>(body.size() - have, length - have), deadline, got) != Io::Ok)
                return false;
            have += got;
            if (have < length && have == body.size())
                body.resize(std::min<std::size_t>(2 * body.size(), length));
        }
        return true;
    }
    // states_request reports whether this receiver's capability answer states
    // a request size.
    bool states_request() const { return (options_.capabilities & receiver_detail::kRequestMask) != 0; }
    // request_limit is the largest request this receiver accepts.
    std::uint32_t request_limit() const {
        if (!states_request()) return options_.max_frame;
        const std::uint32_t n = (options_.capabilities & receiver_detail::kRequestMask) >> receiver_detail::kRequestShift;
        return static_cast<std::uint32_t>(std::min<std::uint64_t>(std::uint64_t(1) << n, kMaxRequestFrame));
    }
    // take_request counts length for the launcher before its bytes are read.
    // Zero accepts it; otherwise reason is the refusal control's word. Requests
    // of up to kDefaultMaxFrame are never counted. held is set when the count
    // must be released with release_request.
    std::uint32_t take_request(std::uint32_t length, bool& held) {
        held = false;
        if (length <= kDefaultMaxFrame || !states_request()) return 0;
        if (length > request_limit()) return receiver_detail::kRefusedTooLarge;
        std::lock_guard<std::mutex> lock(requests_mu_);
        if (requests_held_ + length > receiver_detail::kCallerRequestBytes ||
            requests_held_ + length > receiver_detail::kAllRequestBytes)
            return receiver_detail::kRefusedBusy;
        requests_held_ += length;
        held = true;
        return 0;
    }
    void release_request(std::uint32_t length) {
        std::lock_guard<std::mutex> lock(requests_mu_);
        requests_held_ -= length;
    }
    // refuse_request answers a request the receiver will not take: the call
    // was never dispatched (control_call_refused and one reason word), the
    // declared body is discarded so the caller reads the refusal, and the
    // connection ends.
    void refuse_request(Socket c, std::uint32_t length, std::uint32_t reason) const {
        using namespace receiver_detail;
        char control[8];
        receiver_detail::put32(control, kCallRefused);
        receiver_detail::put32(control + 4, reason);
        if (!write(c, control, sizeof control)) { receiver_detail::close(c); return; }
        const auto deadline = options_.call_budget;
        std::size_t left = length, got = 0;
        char scratch[4096];
        while (left > 0) {
            const std::size_t chunk = std::min<std::size_t>(left, sizeof scratch);
            if (read(c, scratch, chunk, deadline, got) != Io::Ok) { receiver_detail::close(c); return; }
            left -= got;
        }
        finish(c, 0, std::chrono::seconds(1));
    }
    // held_request releases a counted request when its call ends.
    struct HeldRequest {
        Receiver& r;
        std::uint32_t length;
        bool held;
        ~HeldRequest() {
            if (held) r.release_request(length);
        }
    };
    // Answers body through the handlers, with the closed flag set by a watcher
    // that waits for the caller's connection to become readable: its close,
    // or bytes sent before the response, which end the exchange (IPC-S2).
    std::string answer(receiver_detail::Socket c, const ReceiverHandlers& handlers, std::string_view body) const {
        using namespace receiver_detail;
        if (!handlers.watched) return handlers.exchange(body);
        // The watcher shares only this state and is not joined: it ends within
        // one slice of finished, and the reply does not wait for it.
        struct Watch {
            std::atomic<bool> closed{false}, finished{false};
        };
        auto watch = std::make_shared<Watch>();
        std::thread([watch, c] {
            while (!watch->finished) {
                if (poll_one(c, POLLIN, kSliceMs) != 0) {
                    watch->closed = true;
                    return;
                }
            }
        }).detach();
        struct Finish {
            Watch& w;
            ~Finish() { w.finished = true; }
        } finish{*watch};
        return handlers.watched(body, watch->closed);
    }
    template <class F>
    bool call(F&& f) const {
        try {
            f();
            return true;
        } catch (const std::exception& e) {
            note(std::string("receiver: handler failed: ") + e.what());
        } catch (...) {
            note("receiver: handler failed");
        }
        return false;
    }

    // Another process's connection: its header within one second, then the
    // IPC-P3 control, or the close an oversize header gets (IPC-F2).
    void turn_away(Socket c, std::uint64_t peer) const {
        using namespace receiver_detail;
        std::uint32_t header = 0;
        std::size_t got = 0;
        if (!read_word(c, header, std::chrono::seconds(1), got) || header == kClosing ||
            (!(header & kSession) && header > options_.max_frame)) {
            close(c);
            return;
        }
        refuse(c, header & kSession ? 0 : header, peer);
    }

    // The launcher's connection.
    void connection(Socket c, const ReceiverHandlers& handlers) {
        using namespace receiver_detail;
        std::uint32_t header = 0;
        std::size_t got = 0;
        if (!read_word(c, header, options_.call_budget, got) || header == kClosing) { close(c); return; }
        if (!(header & kSession)) { single(c, header, false, handlers); return; }
        const bool hello = header == kHello;
        Session session;
        session.expires = Clock::now() + options_.max_age;
        if (!admit(&session)) {
            // Declined for now: this one request is a single exchange (IPC-S1).
            // After a hello its plain header follows (IPC-S6).
            if (!write_word(c, hello ? kHelloAnswered | (options_.capabilities & kCapabilityBits) : kDecline)) { close(c); return; }
            if (hello) {
                got = 0;
                if (!read_word(c, header, options_.call_budget, got) || (header & kSession)) { close(c); return; }
                single(c, header, false, handlers);
                return;
            }
            single(c, header & kLength, (header & kOneWay) != 0, handlers);
            return;
        }
        const bool open = serve_session(c, session, header, handlers, hello);
        {
            std::lock_guard<std::mutex> lock(mu_);
            sessions_.erase(&session);
        }
        if (open) finish(c, 0, std::chrono::seconds(1));
    }

    // A single exchange (IPC-F3): one request, at most one response, then the
    // client's close.
    void single(Socket c, std::uint32_t length, bool one_way, const ReceiverHandlers& handlers) {
        if (!states_request() && length > options_.max_frame) { receiver_detail::close(c); return; }  // IPC-F2: before allocation
        if (!launcher_.present()) { refuse(c, length, launcher_.pid()); return; }  // IPC-P1
        bool held = false;
        if (const std::uint32_t reason = take_request(length, held); reason != 0) {
            refuse_request(c, length, reason);
            return;
        }
        HeldRequest counted{*this, length, held};
        std::string body, reply;
        if (!read_body(c, length, body)) { receiver_detail::close(c); return; }
        if (one_way) {
            if (handlers.one_way) call([&] { handlers.one_way(body); });
            finish(c, 0, options_.call_budget);
            return;
        }
        if (!call([&] { reply = answer(c, handlers, body); }) || reply.size() > options_.max_frame ||
            !write_frame(c, static_cast<std::uint32_t>(reply.size()), reply)) {
            receiver_detail::close(c);
            return;
        }
        finish(c, 0, options_.call_budget);
    }

    bool admit(Session* session) {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopping_) return false;
        if (sessions_.size() >= options_.max_sessions) {
            bool retired = false;
            for (Session* other : sessions_)
                if (other->retire()) { retired = true; break; }
            if (!retired) return false;
        }
        sessions_.insert(session);
        return true;
    }

    // Sequential exchanges on one connection (IPC-S1..S4). The first request's
    // header is already read. Answers whether the caller still has the
    // connection to close; a refusal has closed it.
    bool serve_session(Socket c, Session& s, std::uint32_t header, const ReceiverHandlers& handlers, bool hello) {
        using namespace receiver_detail;
        if (!write_word(c, hello ? kSession | kHelloAnswered | (options_.capabilities & kCapabilityBits) : kSession)) return true;
        // The hello carried no request: the first one follows as on an idle session.
        if (hello) {
            { std::lock_guard<std::mutex> lock(s.mu); s.fresh = true; }
            const bool read = next_header(c, s, header);
            { std::lock_guard<std::mutex> lock(s.mu); s.fresh = false; }
            if (!read || header == kClosing || !(header & kSession)) return true;
        }
        for (;;) {
            const std::uint32_t length = header & kLength;
            const bool one_way = (header & kOneWay) != 0;
            if (!states_request() && length > options_.max_frame) return true;
            // IPC-P1: the peer is rechecked before every body.
            if (!launcher_.present()) { refuse(c, length, launcher_.pid()); return false; }
            bool held = false;
            if (const std::uint32_t reason = take_request(length, held); reason != 0) {
                refuse_request(c, length, reason);
                return true;
            }
            HeldRequest counted{*this, length, held};
            std::string body;
            if (!read_body(c, length, body) || s.expired()) return true;
            bool keep;
            if (one_way) {
                if (!handlers.one_way || !call([&] { handlers.one_way(body); })) return true;
                keep = !(s.retiring || s.expired() || stopping_);
                if (!write_word(c, keep ? kSession : 0u)) return true;
            } else {
                std::string reply;
                if (!call([&] { reply = answer(c, handlers, body); }) || reply.size() > options_.max_frame) return true;
                // Bytes sent before the response break the session (IPC-S2).
                if (poll_one(c, POLLIN, 0) != 0) return true;
                keep = !(s.retiring || s.expired() || stopping_);
                if (!write_frame(c, static_cast<std::uint32_t>(reply.size()) | (keep ? kSession : 0u), reply)) return true;
            }
            if (!keep || !next_header(c, s, header)) return true;
            if (header == kClosing || !(header & kSession)) return true;
        }
    }

    // Waits for an idle session's next header. A session retired, expired,
    // stopped or idle too long before any byte of it arrived ends with the
    // closing marker (IPC-S4).
    bool next_header(Socket c, Session& s, std::uint32_t& header) {
        {
            std::lock_guard<std::mutex> lock(s.mu);
            s.idle = true;
        }
        const auto until = std::min(Clock::now() + options_.idle, s.expires);
        const Io w = wait(c, POLLIN, until, [&s] { return s.retiring.load(); });
        bool retiring;
        {
            std::lock_guard<std::mutex> lock(s.mu);
            s.idle = false;
            retiring = s.retiring || s.expired() || stopping_;
            if (retiring) s.retiring = true;
        }
        if (w == Io::Failed) return false;
        if (retiring || w != Io::Ok) {
            write_word(c, receiver_detail::kClosing);
            return false;
        }
        std::size_t got = 0;
        return read_word(c, header, options_.call_budget, got) && !s.expired();
    }

    receiver_detail::Launcher launcher_;
    ReceiverOptions options_;
    Socket listener_;
    std::atomic<bool> stopping_{false};
    std::mutex mu_;
    std::condition_variable done_;
    unsigned connections_ = 0, refusals_ = 0;
    std::set<Session*> sessions_;
    std::mutex requests_mu_;
    std::uint64_t requests_held_ = 0;
};
}}  // namespace abstraction::ipc
