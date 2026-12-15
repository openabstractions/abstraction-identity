// The client half of listen/FRAMING.md "Channels" (ipc CONTRACT.md IPC-S7 to
// IPC-S10), for every language that loads this library: one connection per
// endpoint and server expectation carries every call of this process
// concurrently, bound once. Reads run on one reader thread that waits in the
// kernel; each call waits on its own signal. Channels run on Windows and Linux;
// the plain exchange at the top serves every platform.
#include "client_core.h"
namespace abstraction { namespace ipc_core {
// The rest of an exchange on a connection answered with a plain header: one
// frame, or for one-way the server's close.
oa_ipc_status finish_single(oa_ipc_connection* c, uint32_t max_reply, bool one_way, oa_ipc_reply** reply) {
    if (one_way) {
        unsigned char byte;
        size_t n = 0;
        const auto status = oa_ipc_read(c, &byte, 1, &n);
        if (status == OA_IPC_OK && n == 1 && byte == 0xFF) {
            unsigned char rest[3];
            size_t got = 0;
            const auto tail = read_exact(c, rest, sizeof rest, &got);
            if (tail != OA_IPC_OK) return tail;
            const unsigned char header[4] = {byte, rest[0], rest[1], rest[2]};
            if (is_refusal(get_u32(header))) return read_refusal(c, get_u32(header));
        }
        return status == OA_IPC_DISCONNECTED ? OA_IPC_OK : status == OA_IPC_OK ? OA_IPC_IO_ERROR : status;
    }
    unsigned char header[4];
    size_t got = 0;
    auto status = read_exact(c, header, 4, &got);
    if (status != OA_IPC_OK) return status;
    const uint32_t length = get_u32(header);
    if (is_refusal(length)) return read_refusal(c, length);
    if (length > max_reply || length > kLengthMask) return OA_IPC_INVALID_ARGUMENT;
    auto out = std::make_unique<oa_ipc_reply>();
    out->bytes.resize(length);
    if (length && (status = read_exact(c, out->bytes.data(), length, &got)) != OA_IPC_OK) return status;
    *reply = out.release();
    return OA_IPC_OK;
}
}}  // namespace abstraction::ipc_core
#if defined(_WIN32) || defined(__linux__)
#include <algorithm>
#include <climits>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>
namespace abstraction { namespace ipc_core {
namespace {
constexpr uint32_t kLastCallId = kControlFloor;
constexpr size_t kChannelInline = size_t(64) << 10;
constexpr auto kOlderMemory = std::chrono::seconds(30);

using abstraction::local_stream::Cancellation;
namespace io = abstraction::local_stream::detail;
using Native = decltype(std::declval<abstraction::local_stream::Stream&>().native_handle());
// The platform: one read or write step (*moved 0 is the end of stream), a
// wait for a call's signal or its cancellation, and waking a blocked reader.
#ifdef _WIN32
oa_ipc_status channel_io(bool writing, Native h, unsigned char* bytes, size_t length, SessionClock::time_point deadline,
    Cancellation* cancellation, size_t* moved) {
    DWORD n = 0;
    const auto count = static_cast<DWORD>(std::min<size_t>(length, INT_MAX));
    const bool done = writing ? io::overlapped_io(&::WriteFile, h, bytes, count, deadline, &n, cancellation)
                              : io::overlapped_io(&::ReadFile, h, bytes, count, deadline, &n, cancellation);
    *moved = n;
    if (done) return OA_IPC_OK;
    const auto err = ::GetLastError();
    if (cancellation && cancellation->requested()) return OA_IPC_CANCELLED;
    if (err == ERROR_TIMEOUT) return OA_IPC_TIMEOUT;
    if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA) return OA_IPC_DISCONNECTED;
    return OA_IPC_IO_ERROR;
}
bool wait_signal(Cancellation& done, Cancellation* stop, SessionClock::time_point deadline) {
    HANDLE events[2]{done.wake(), stop ? stop->wake() : nullptr};
    return ::WaitForMultipleObjects(stop ? 2 : 1, events, FALSE,
        static_cast<DWORD>(io::remaining_ms(deadline))) == WAIT_OBJECT_0;
}
void interrupt(Native h) { ::CancelIoEx(h, nullptr); }
#else
oa_ipc_status channel_io(bool writing, Native fd, unsigned char* bytes, size_t length, SessionClock::time_point deadline,
    Cancellation* cancellation, size_t* moved) {
    *moved = 0;
    for (;;) {
        if (!io::wait_ready(fd, writing ? POLLOUT : POLLIN, deadline, cancellation)) {
            if (cancellation && cancellation->requested()) return OA_IPC_CANCELLED;
            return io::remaining_ms(deadline) == 0 ? OA_IPC_TIMEOUT : OA_IPC_IO_ERROR;
        }
        const auto count = std::min<size_t>(length, INT_MAX);
        const ssize_t n = writing ? ::send(fd, bytes, count, io::kSendFlags) : ::recv(fd, bytes, count, 0);
        if (n >= 0) { *moved = static_cast<size_t>(n); return OA_IPC_OK; }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return errno == EPIPE || errno == ECONNRESET ? OA_IPC_DISCONNECTED : OA_IPC_IO_ERROR;
    }
}
bool wait_signal(Cancellation& done, Cancellation* stop, SessionClock::time_point deadline) {
    pollfd waits[2]{{done.wake(), POLLIN, 0}, {stop ? stop->wake() : -1, POLLIN, 0}};
    for (;;) {
        if (done.requested()) return true;
        const int left = io::remaining_ms(deadline);
        if ((stop && stop->requested()) || left == 0) return false;
        if (::poll(waits, stop ? 2 : 1, left) < 0 && errno != EINTR) return done.requested();
    }
}
void interrupt(Native) {}  // the reader's wait includes the channel's stop signal
#endif
// One write of every byte, with this write's own deadline and cancellation.
oa_ipc_status channel_write(Native h, const unsigned char* bytes, size_t length, SessionClock::time_point deadline,
    Cancellation* cancellation, size_t* moved) {
    *moved = 0;
    while (*moved < length) {
        size_t n = 0;
        const auto status = channel_io(true, h, const_cast<unsigned char*>(bytes + *moved), length - *moved,
            deadline, cancellation, &n);
        if (status != OA_IPC_OK) return status;
        if (n == 0) return OA_IPC_DISCONNECTED;
        *moved += n;
    }
    return OA_IPC_OK;
}

struct ChannelCall {
    Cancellation done;  // signalled once, when the call finishes
    uint32_t limit;
    bool one_way;
    oa_ipc_status status = OA_IPC_OK;
    bool undispatched = false;
    std::vector<unsigned char> reply;
    ChannelCall(uint32_t max_reply, bool oneway) : limit(max_reply), one_way(oneway) {}
};

struct Channel {
    std::string key;
    oa_ipc_connection* connection;  // opened and verified; closed with the channel
    Native handle;
    uint32_t capabilities;
    std::mutex wm;  // one frame at a time on the wire; ids go out in order
    std::mutex mu;  // calls, next, closing, ended
    std::unordered_map<uint32_t, std::shared_ptr<ChannelCall>> calls;
    uint32_t next = 0;
    bool closing = false, ended = false;
    // Wakes the reader when the process ends the channel.
    Cancellation stop;
    // Bytes read ahead of the reader's current frame.
    std::vector<unsigned char> buffer = std::vector<unsigned char>(kChannelInline + 8);
    size_t at = 0, end = 0;
    Channel(std::string k, oa_ipc_connection* c, uint32_t caps)
        : key(std::move(k)), connection(c), handle(c->stream.native_handle()), capabilities(caps) {}
    ~Channel() { oa_ipc_close(connection); }
};

struct ChannelRegistry {
    std::mutex mu;
    std::unordered_map<std::string, std::shared_ptr<Channel>> open;
    std::unordered_map<std::string, SessionClock::time_point> older;
    // One opening at a time per endpoint: concurrent first calls wait for it
    // and share its channel.
    std::unordered_map<std::string, std::shared_ptr<std::timed_mutex>> opening;
};
// Never destroyed: a channel's reader may run while the process exits.
ChannelRegistry& channel_registry() { static auto* r = new ChannelRegistry; return *r; }

bool endpoint_is_older(const std::string& key) {
    auto& r = channel_registry();
    std::lock_guard<std::mutex> lock(r.mu);
    auto it = r.older.find(key);
    if (it == r.older.end()) return false;
    if (SessionClock::now() < it->second) return true;
    r.older.erase(it);
    return false;
}
void mark_older(const std::string& key) {
    auto& r = channel_registry();
    std::lock_guard<std::mutex> lock(r.mu);
    r.older[key] = SessionClock::now() + kOlderMemory;
}
void drop_channel(const std::shared_ptr<Channel>& ch) {
    auto& r = channel_registry();
    std::lock_guard<std::mutex> lock(r.mu);
    auto it = r.open.find(ch->key);
    if (it != r.open.end() && it->second == ch) r.open.erase(it);
}
void finish_call(ChannelCall& call, oa_ipc_status status) {
    call.status = status;
    call.done.signal();
}
// end stops new calls, fails every waiting call and cancels pending I/O.
void end_channel(const std::shared_ptr<Channel>& ch, oa_ipc_status status) {
    std::unordered_map<uint32_t, std::shared_ptr<ChannelCall>> waiting;
    {
        std::lock_guard<std::mutex> lock(ch->mu);
        ch->closing = ch->ended = true;
        waiting.swap(ch->calls);
    }
    drop_channel(ch);
    for (auto& entry : waiting) finish_call(*entry.second, status);
    ch->stop.signal();
    interrupt(ch->handle);
}
oa_ipc_status channel_read(Channel& ch, unsigned char* out, size_t length) {
    while (length) {
        if (ch.at == ch.end) {
            size_t n = 0;
            ch.at = ch.end = 0;
            unsigned char* target = length >= ch.buffer.size() ? out : ch.buffer.data();
            const auto status = channel_io(false, ch.handle, target, target == out ? length : ch.buffer.size(),
                abstraction::local_stream::no_deadline, &ch.stop, &n);
            if (status != OA_IPC_OK) return status;
            if (n == 0) return OA_IPC_DISCONNECTED;
            if (target == out) { out += n; length -= n; continue; }
            ch.end = n;
        }
        const size_t take = std::min(length, ch.end - ch.at);
        if (out) { std::memcpy(out, ch.buffer.data() + ch.at, take); out += take; }
        ch.at += take;
        length -= take;
    }
    return OA_IPC_OK;
}
oa_ipc_status channel_discard(Channel& ch, size_t length) {
    unsigned char sink[4096];
    while (length) {
        const size_t part = std::min(length, sizeof sink);
        const auto status = channel_read(ch, sink, part);
        if (status != OA_IPC_OK) return status;
        length -= part;
    }
    return OA_IPC_OK;
}
std::shared_ptr<ChannelCall> take_call(Channel& ch, uint32_t id) {
    std::lock_guard<std::mutex> lock(ch.mu);
    auto it = ch.calls.find(id);
    if (it == ch.calls.end()) return nullptr;
    auto call = it->second;
    ch.calls.erase(it);
    return call;
}
// The receiver's closing marker: calls after last were not dispatched and
// repeat on a new channel; earlier ones still get replies.
void channel_retired(const std::shared_ptr<Channel>& ch, uint32_t last) {
    std::vector<std::shared_ptr<ChannelCall>> undispatched;
    {
        std::lock_guard<std::mutex> lock(ch->mu);
        ch->closing = true;
        for (auto it = ch->calls.begin(); it != ch->calls.end();) {
            if (it->first > last) { undispatched.push_back(it->second); it = ch->calls.erase(it); }
            else ++it;
        }
    }
    drop_channel(ch);
    for (auto& call : undispatched) { call->undispatched = true; finish_call(*call, OA_IPC_IO_ERROR); }
}
void channel_reader(std::shared_ptr<Channel> ch) {
    unsigned char h[8];
    for (;;) {
        auto status = channel_read(*ch, h, sizeof h);
        if (status != OA_IPC_OK) { end_channel(ch, status == OA_IPC_CANCELLED ? OA_IPC_DISCONNECTED : status); return; }
        const uint32_t word = get_u32(h), id = get_u32(h + 4);
        if (word == kSessionClosing) { channel_retired(ch, id); continue; }
        if (word == kCallEnded) {
            // The receiver ended the call without a reply: a lost reply.
            if (auto call = take_call(*ch, id)) finish_call(*call, OA_IPC_DISCONNECTED);
            continue;
        }
        if (word == kProofRefusal) {
            unsigned char tokens[2];
            if ((status = channel_read(*ch, tokens, sizeof tokens)) != OA_IPC_OK) { end_channel(ch, status); return; }
            if (tokens[0] > 5 || tokens[1] > 8 || (tokens[0] == 0) != (tokens[1] == 0)) { end_channel(ch, OA_IPC_IO_ERROR); return; }
            if (auto call = take_call(*ch, id)) finish_call(*call, OA_IPC_PROOF_UNAVAILABLE);
            continue;
        }
        if (word == kCallRefused) {
            // The receiver discards the body; the channel continues.
            unsigned char reason[4];
            if ((status = channel_read(*ch, reason, sizeof reason)) != OA_IPC_OK) { end_channel(ch, status); return; }
            const auto refused = request_refusal(get_u32(reason));
            if (refused == OA_IPC_IO_ERROR) { end_channel(ch, refused); return; }
            if (auto call = take_call(*ch, id)) finish_call(*call, refused);
            continue;
        }
        if (!(word & kSessionFlag) || (word & kOneWayFlag)) { end_channel(ch, OA_IPC_IO_ERROR); return; }
        const uint32_t length = word & kLengthMask;
        auto call = take_call(*ch, id);
        oa_ipc_status result = OA_IPC_OK;
        if (!call || (call->one_way && length) || length > call->limit) {
            // A cancelled call's reply, or one the call cannot take.
            if ((status = channel_discard(*ch, length)) != OA_IPC_OK) { end_channel(ch, status); return; }
            if (!call) continue;
            result = call->one_way ? OA_IPC_IO_ERROR : OA_IPC_INVALID_ARGUMENT;
        } else if (!call->one_way) {
            call->reply.resize(length);
            if (length && (status = channel_read(*ch, call->reply.data(), length)) != OA_IPC_OK) {
                finish_call(*call, status);
                end_channel(ch, status);
                return;
            }
        }
        // A client that expects a server checks its evidence before it takes
        // each reply.
        if (ch->connection->server && !ch->connection->server->check()) {
            finish_call(*call, OA_IPC_UNTRUSTED);
            end_channel(ch, OA_IPC_UNTRUSTED);
            return;
        }
        finish_call(*call, result);
    }
}

enum class ChannelOpened { channel, older, served };
// open_channel opens and binds a channel, or learns that the endpoint takes
// the older forms, or serves this call as one plain exchange when the
// receiver declines a channel for now.
ChannelOpened open_channel(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, bool one_way,
    oa_ipc_retime_fn retime, void* retime_context, bool initial_open, bool large,
    std::shared_ptr<Channel>* out, oa_ipc_reply** reply, size_t* sent, oa_ipc_status* served) {
    Owned c;
    auto status = open_for(path, deadline, cancellation, expectation, &c.c);
    if (status != OA_IPC_OK) {
        *served = initial_open && status == OA_IPC_IO_ERROR ? OA_IPC_OPEN_IO_ERROR : status;
        return ChannelOpened::served;
    }
    unsigned char word[4];
    size_t moved = 0, got = 0;
    put_u32(word, kChannelOpen);
    if ((status = write_all(c.c, word, 4, &moved)) != OA_IPC_OK) {
        *served = refusal_after_write_error(c.c, status, true);
        return ChannelOpened::served;
    }
    status = read_exact(c.c, word, 4, &got);
    if (status != OA_IPC_OK) {
        if (got == 0 && (status == OA_IPC_DISCONNECTED || status == OA_IPC_IO_ERROR)) {
            // Closed before answering: a receiver built before channels.
            mark_older(key);
            return ChannelOpened::older;
        }
        *served = status;
        return ChannelOpened::served;
    }
    const uint32_t answer = get_u32(word);
    if (answer == kProofRefusal) { *served = read_proof_refusal(c.c); return ChannelOpened::served; }
    const uint32_t tag = answer & kHelloTags;
    if (answer == kSessionAccept || answer == kSessionDecline || answer == kSessionUnsupported || answer == kChannelOpen) {
        // A receiver that predates channels refused the word as an oversized
        // request, or a peer echoed it; nothing was dispatched.
        mark_older(key);
        return ChannelOpened::older;
    }
    c.c->capabilities = answer & kHelloCapabilities;
    if (tag == kHelloDecline || tag == kHelloSingle) {
        // One plain exchange on this connection.
        if (tag == kHelloSingle) mark_single(key);
        if (!request_fits(c.c->capabilities, frame_length, large)) {
            *served = OA_IPC_TOO_LARGE;
            return ChannelOpened::served;
        }
        if (retime && !one_way)
            status = write_budgeted_request(c.c, 0, frame, frame_length, deadline, retime, retime_context, sent);
        else
            status = write_request(c.c, 0, frame, frame_length, sent);
        *served = status == OA_IPC_OK ? finish_single(c.c, max_reply, one_way, reply) : status;
        return ChannelOpened::served;
    }
    if (tag != kHelloAccept) { *served = OA_IPC_IO_ERROR; return ChannelOpened::served; }
    auto ch = std::make_shared<Channel>(key, c.c, c.c->capabilities);
    c.release();
    std::thread(channel_reader, ch).detach();
    *out = ch;
    return ChannelOpened::channel;
}

// One call on a channel. undispatched reports a call that reached no handler
// and repeats on a new channel.
oa_ipc_status channel_call(const std::shared_ptr<Channel>& ch, const unsigned char* frame, size_t frame_length,
    uint32_t max_reply, bool one_way, SessionClock::time_point deadline, oa_ipc_cancellation* cancellation,
    oa_ipc_retime_fn retime, void* retime_context, bool large, oa_ipc_reply** reply, size_t* sent, bool* undispatched) {
    *undispatched = false;
    if (!request_fits(ch->capabilities, frame_length, large)) return OA_IPC_TOO_LARGE;
    const void* body = frame;
    size_t length = frame_length;
    if (retime && deadline != abstraction::local_stream::no_deadline && (ch->capabilities & kCapabilityTimeout)) {
        const auto rebuilt = retime(retime_context, remaining_ms(deadline), &body, &length);
        if (rebuilt != OA_IPC_OK) return rebuilt;
        if ((!body && length) || length >= kMaxChannelFrame) return OA_IPC_INVALID_ARGUMENT;
        if (!retimed_fits(ch->capabilities, frame_length, length)) { body = frame; length = frame_length; }
    }
    const auto budget = deadline == abstraction::local_stream::no_deadline ? SessionClock::duration::zero() :
        deadline - SessionClock::now();
    auto call = std::make_shared<ChannelCall>(max_reply, one_way);
    std::vector<unsigned char> head(8 + (length <= kChannelInline ? length : 0));
    put_u32(head.data(), kSessionFlag | (one_way ? kOneWayFlag : 0) | static_cast<uint32_t>(length));
    if (length && length <= kChannelInline) std::memcpy(head.data() + 8, body, length);
    auto* stop = cancellation ? cancellation->state.get() : nullptr;
    uint32_t id = 0;
    size_t moved = 0;
    oa_ipc_status status;
    {
        // Ids go on the wire in increasing order: the id is taken under the
        // write lock.
        std::lock_guard<std::mutex> write(ch->wm);
        {
            std::lock_guard<std::mutex> lock(ch->mu);
            if (ch->closing) { *undispatched = true; return OA_IPC_IO_ERROR; }
            id = ++ch->next;
            if (id >= kLastCallId) ch->closing = true;
            ch->calls[id] = call;
        }
        if (id >= kLastCallId) drop_channel(ch);
        put_u32(head.data() + 4, id);
        status = channel_write(ch->handle, head.data(), head.size(), deadline, stop, &moved);
        if (status == OA_IPC_OK && length > kChannelInline) {
            size_t more = 0;
            status = channel_write(ch->handle, static_cast<const unsigned char*>(body), length, deadline, stop, &more);
            moved += more;
        }
    }
    if (status != OA_IPC_OK) {
        take_call(*ch, id);
        if (moved == 0 && status != OA_IPC_TIMEOUT && status != OA_IPC_CANCELLED) {
            // No byte reached the receiver.
            end_channel(ch, status);
            *undispatched = true;
            return status;
        }
        // A partial frame leaves the receiver unable to find the next one.
        if (moved) end_channel(ch, status);
        *sent = moved > 8 ? std::min(moved - 8, length) : 0;
        return status;
    }
    *sent = length;
    const bool finished = wait_signal(call->done, stop, deadline);
    if (!finished && take_call(*ch, id)) {
        // Cancelled or out of budget: the receiver ends the call's wait. The
        // cancel gets the call's own budget for its write.
        unsigned char control[8];
        put_u32(control, kCallCancel);
        put_u32(control + 4, id);
        const auto cancel_by = budget > SessionClock::duration::zero() ? SessionClock::now() + budget : abstraction::local_stream::no_deadline;
        {
            std::lock_guard<std::mutex> write(ch->wm);
            size_t cancel_moved = 0;
            if (channel_write(ch->handle, control, sizeof control, cancel_by, nullptr, &cancel_moved) != OA_IPC_OK)
                end_channel(ch, OA_IPC_IO_ERROR);
        }
        return stop && stop->requested() ? OA_IPC_CANCELLED : OA_IPC_TIMEOUT;
    }
    if (!finished) wait_signal(call->done, nullptr, abstraction::local_stream::no_deadline);  // the reader is delivering it now
    if (call->undispatched) { *undispatched = true; *sent = 0; return OA_IPC_IO_ERROR; }
    if (call->status != OA_IPC_OK) return call->status;
    if (!one_way) {
        auto out = std::make_unique<oa_ipc_reply>();
        out->bytes = std::move(call->reply);
        *reply = out.release();
    }
    return OA_IPC_OK;
}

} // namespace

bool served_on_channel(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, bool one_way,
    oa_ipc_retime_fn retime, void* retime_context, bool initial_open, bool large,
    oa_ipc_reply** reply, size_t* sent, oa_ipc_status* status) {
#ifdef ABSTRACTION_IPC_TEST_HOOKS
    // The session test build speaks the sequential forms its peers expect.
    constexpr bool channels = false;
#else
    constexpr bool channels = true;
#endif
    if (!channels || frame_length >= kMaxChannelFrame || endpoint_is_older(key)) return false;
    for (int attempt = 0; attempt < kSessionAttempts; ++attempt) {
        auto& r = channel_registry();
        std::shared_ptr<Channel> ch;
        std::shared_ptr<std::timed_mutex> opening;
        {
            std::lock_guard<std::mutex> lock(r.mu);
            auto it = r.open.find(key);
            if (it != r.open.end()) ch = it->second;
            else {
                auto& slot = r.opening[key];
                if (!slot) slot = std::make_shared<std::timed_mutex>();
                opening = slot;
            }
        }
        if (!ch) {
            std::unique_lock<std::timed_mutex> held(*opening, std::defer_lock);
            if (!(deadline == abstraction::local_stream::no_deadline ? (held.lock(), true) : held.try_lock_until(deadline))) {
                *status = OA_IPC_TIMEOUT;
                return true;
            }
            {
                std::lock_guard<std::mutex> lock(r.mu);
                auto it = r.open.find(key);
                if (it != r.open.end()) ch = it->second;
            }
            if (!ch) {
                if (endpoint_is_older(key)) return false;
                const auto opened = open_channel(path, key, deadline, cancellation, expectation, frame, frame_length,
                    max_reply, one_way, retime, retime_context, initial_open, large, &ch, reply, sent, status);
                if (opened == ChannelOpened::older) return false;
                if (opened == ChannelOpened::served) return true;
                std::lock_guard<std::mutex> lock(r.mu);
                r.open[key] = ch;
            }
            initial_open = false;
        }
        bool undispatched = false;
        *status = channel_call(ch, frame, frame_length, max_reply, one_way, deadline, cancellation,
            retime, retime_context, large, reply, sent, &undispatched);
        if (!undispatched) return true;
    }
    *status = OA_IPC_IO_ERROR;
    return true;
}
}}  // namespace abstraction::ipc_core
#endif
