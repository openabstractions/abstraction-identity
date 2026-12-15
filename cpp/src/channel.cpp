// The client half of listen/FRAMING.md "Channels" (ipc CONTRACT.md IPC-S7 to
// IPC-S10, IPC-S13), for every language that loads this library: one connection
// per endpoint and server expectation carries every call of this process, bound
// once. One reader thread waits in the kernel; each call waits on its own signal.
// Channels run on Windows and Linux; the plain exchange at the top on all.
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
    Cancellation stop;  // wakes the reader when the process ends the channel
    std::vector<unsigned char> buffer = std::vector<unsigned char>(kChannelInline + 8);  // read ahead of the current frame
    size_t at = 0, end = 0;
    Channel(std::string k, oa_ipc_connection* c, uint32_t caps)
        : key(std::move(k)), connection(c), handle(c->stream.native_handle()), capabilities(caps) {}
    ~Channel() { oa_ipc_close(connection); }
};

struct ChannelRegistry {
    std::mutex mu;
    std::unordered_map<std::string, std::shared_ptr<Channel>> open;
    std::unordered_map<std::string, SessionClock::time_point> older;
    std::unordered_map<std::string, std::shared_ptr<std::timed_mutex>> opening;  // one per endpoint; first calls share it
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
void finish_call(ChannelCall& call, oa_ipc_status status) { call.status = status; call.done.signal(); }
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
// Reads length bytes into out, or with out null discards them.
oa_ipc_status channel_read(Channel& ch, unsigned char* out, size_t length) {
    while (length) {
        if (ch.at == ch.end) {
            size_t n = 0;
            ch.at = ch.end = 0;
            unsigned char* target = out && length >= ch.buffer.size() ? out : ch.buffer.data();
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
        for (auto it = ch->calls.begin(); it != ch->calls.end();)
            if (it->first > last) { undispatched.push_back(it->second); it = ch->calls.erase(it); } else ++it;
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
            if ((status = channel_read(*ch, nullptr, length)) != OA_IPC_OK) { end_channel(ch, status); return; }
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
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, bool one_way, bool continued,
    oa_ipc_retime_fn retime, void* retime_context, bool initial_open,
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
        // Parts need a channel: nothing of the request is sent.
        if (continued && frame_length > kPartBytes) {
            *served = tag == kHelloSingle ? OA_IPC_TOO_LARGE : OA_IPC_BUSY;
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

// The call's cancel control, written with the call's own budget.
void send_cancel(const std::shared_ptr<Channel>& ch, uint32_t id, SessionClock::duration budget) {
    unsigned char control[8];
    put_u32(control, kCallCancel);
    put_u32(control + 4, id);
    size_t moved = 0;
    std::lock_guard<std::mutex> write(ch->wm);
    if (channel_write(ch->handle, control, sizeof control, budget > SessionClock::duration::zero() ?
            SessionClock::now() + budget : abstraction::local_stream::no_deadline, nullptr, &moved) != OA_IPC_OK)
        end_channel(ch, OA_IPC_IO_ERROR);
}
// Writes a call's ordinary request (word, id, body) or a part (part word, id,
// length, body); *moved counts its bytes, header included.
oa_ipc_status write_call_frame(Channel& ch, bool part, uint32_t word, uint32_t id, const unsigned char* body,
    size_t length, SessionClock::time_point deadline, Cancellation* stop, size_t* moved) {
    const size_t header = part ? 12 : 8;
    std::vector<unsigned char> head(header + (length <= kChannelInline ? length : 0));
    put_u32(head.data(), word);
    put_u32(head.data() + 4, id);
    if (part) put_u32(head.data() + 8, static_cast<uint32_t>(length));
    if (length && length <= kChannelInline) std::memcpy(head.data() + header, body, length);
    size_t more = 0;
    auto status = channel_write(ch.handle, head.data(), head.size(), deadline, stop, moved);
    if (status == OA_IPC_OK && length > kChannelInline) status = channel_write(ch.handle, body, length, deadline, stop, &more);
    *moved += more;
    return status;
}
// Writes one frame of a call, taking the call's id with its first frame: ids go
// on the wire in increasing order, so the id is taken under the write lock. It
// returns false, writing nothing, when the channel closes to new calls.
bool send_frame(const std::shared_ptr<Channel>& ch, const std::shared_ptr<ChannelCall>& call, uint32_t* id, bool part,
    const unsigned char* body, size_t length, SessionClock::time_point deadline, Cancellation* stop, size_t* moved,
    oa_ipc_status* status) {
    std::lock_guard<std::mutex> write(ch->wm);
    if (!*id) {
        {
            std::lock_guard<std::mutex> lock(ch->mu);
            if (ch->closing) return false;
            *id = ++ch->next;
            if (*id >= kLastCallId) ch->closing = true;
            ch->calls[*id] = call;
        }
        if (*id >= kLastCallId) drop_channel(ch);
    }
    *status = write_call_frame(*ch, part, part ? kRequestPart : kSessionFlag | (call->one_way ? kOneWayFlag : 0) |
        static_cast<uint32_t>(length), *id, body, length, deadline, stop, moved);
    return true;
}
// A failed write: a failed connection or a partial frame ends the channel, and
// a stop between two frames cancels the call. undispatched reports a call
// that sent nothing over a failed connection: it repeats on a new channel.
oa_ipc_status write_failed(const std::shared_ptr<Channel>& ch, uint32_t id, oa_ipc_status status, size_t done,
    size_t moved, SessionClock::duration budget, bool* undispatched) {
    take_call(*ch, id);
    const bool stopped = status == OA_IPC_TIMEOUT || status == OA_IPC_CANCELLED;
    if (!stopped || moved) end_channel(ch, status);
    else if (done) send_cancel(ch, id, budget);
    *undispatched = !stopped && !done && !moved;
    return status;
}
// Waits for a call whose request is written and gives its outcome.
oa_ipc_status await_call(const std::shared_ptr<Channel>& ch, ChannelCall& call, uint32_t id,
    SessionClock::time_point deadline, Cancellation* stop, SessionClock::duration budget, oa_ipc_reply** reply,
    size_t* sent, bool* undispatched) {
    const bool finished = wait_signal(call.done, stop, deadline);
    if (!finished && take_call(*ch, id)) {
        // Cancelled or out of budget: the receiver ends the call's wait.
        send_cancel(ch, id, budget);
        return stop && stop->requested() ? OA_IPC_CANCELLED : OA_IPC_TIMEOUT;
    }
    if (!finished) wait_signal(call.done, nullptr, abstraction::local_stream::no_deadline);  // the reader is delivering it now
    if (call.undispatched) { *undispatched = true; *sent = 0; return OA_IPC_IO_ERROR; }
    if (call.status != OA_IPC_OK) return call.status;
    if (!call.one_way) {
        auto out = std::make_unique<oa_ipc_reply>();
        out->bytes = std::move(call.reply);
        *reply = out.release();
    }
    return OA_IPC_OK;
}
SessionClock::duration budget_of(SessionClock::time_point d) {
    return d == abstraction::local_stream::no_deadline ? SessionClock::duration::zero() : d - SessionClock::now();
}

// One call of one frame on a channel. undispatched reports a call that reached
// no handler and repeats on a new channel.
oa_ipc_status channel_call(const std::shared_ptr<Channel>& ch, const unsigned char* frame, size_t frame_length,
    uint32_t max_reply, bool one_way, SessionClock::time_point deadline, oa_ipc_cancellation* cancellation,
    oa_ipc_retime_fn retime, void* retime_context, oa_ipc_reply** reply, size_t* sent, bool* undispatched) {
    *undispatched = false;
    const void* body = frame;
    size_t length = frame_length, moved = 0;
    if (retime && deadline != abstraction::local_stream::no_deadline && (ch->capabilities & kCapabilityTimeout)) {
        const auto rebuilt = retime(retime_context, remaining_ms(deadline), &body, &length);
        if (rebuilt != OA_IPC_OK) return rebuilt;
        if ((!body && length) || length >= kMaxChannelFrame) return OA_IPC_INVALID_ARGUMENT;
    }
    const auto budget = budget_of(deadline);
    auto call = std::make_shared<ChannelCall>(max_reply, one_way);
    auto* stop = cancellation ? cancellation->state.get() : nullptr;
    uint32_t id = 0;
    oa_ipc_status status;
    if (!send_frame(ch, call, &id, false, static_cast<const unsigned char*>(body), length, deadline, stop, &moved, &status)) {
        *undispatched = true;
        return OA_IPC_IO_ERROR;
    }
    *sent = moved > 8 ? std::min(moved - 8, length) : 0;
    if (status != OA_IPC_OK) return write_failed(ch, id, status, 0, moved, budget, undispatched);
    return await_call(ch, *call, id, deadline, stop, budget, reply, sent, undispatched);
}

// The endpoint's channel, opened at its first call; older when the endpoint
// takes the earlier forms, served when the opening ended this call.
ChannelOpened acquire_channel(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, bool one_way, bool continued,
    oa_ipc_retime_fn retime, void* retime_context, bool& initial_open,
    std::shared_ptr<Channel>* ch, oa_ipc_reply** reply, size_t* sent, oa_ipc_status* status) {
    auto& r = channel_registry();
    std::shared_ptr<std::timed_mutex> opening;
    {
        std::lock_guard<std::mutex> lock(r.mu);
        auto it = r.open.find(key);
        if (it != r.open.end()) {
            *ch = it->second;
            return ChannelOpened::channel;
        }
        auto& slot = r.opening[key];
        if (!slot) slot = std::make_shared<std::timed_mutex>();
        opening = slot;
    }
    std::unique_lock<std::timed_mutex> held(*opening, std::defer_lock);
    if (!(deadline == abstraction::local_stream::no_deadline ? (held.lock(), true) : held.try_lock_until(deadline))) {
        *status = OA_IPC_TIMEOUT;
        return ChannelOpened::served;
    }
    {
        std::lock_guard<std::mutex> lock(r.mu);
        auto it = r.open.find(key);
        if (it != r.open.end()) {
            *ch = it->second;
            return ChannelOpened::channel;
        }
    }
    if (endpoint_is_older(key)) return ChannelOpened::older;
    const auto opened = open_channel(path, key, deadline, cancellation, expectation, frame, frame_length,
        max_reply, one_way, continued, retime, retime_context, initial_open, ch, reply, sent, status);
    initial_open = false;
    if (opened == ChannelOpened::channel) {
        std::lock_guard<std::mutex> lock(r.mu);
        r.open[key] = *ch;
    }
    return opened;
}
} // namespace

bool served_on_channel(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, bool one_way,
    oa_ipc_retime_fn retime, void* retime_context, bool initial_open,
    oa_ipc_reply** reply, size_t* sent, oa_ipc_status* status) {
#ifdef ABSTRACTION_IPC_TEST_HOOKS
    // The session test build speaks the sequential forms its peers expect.
    constexpr bool channels = false;
#else
    constexpr bool channels = true;
#endif
    if (!channels || frame_length >= kMaxChannelFrame || endpoint_is_older(key)) return false;
    for (int attempt = 0; attempt < kSessionAttempts; ++attempt) {
        std::shared_ptr<Channel> ch;
        const auto opened = acquire_channel(path, key, deadline, cancellation, expectation, frame, frame_length,
            max_reply, one_way, false, retime, retime_context, initial_open, &ch, reply, sent, status);
        if (opened != ChannelOpened::channel) return opened == ChannelOpened::served;
        bool undispatched = false;
        *status = channel_call(ch, frame, frame_length, max_reply, one_way, deadline, cancellation,
            retime, retime_context, reply, sent, &undispatched);
        if (!undispatched) return true;
    }
    *status = OA_IPC_IO_ERROR;
    return true;
}

// A request in parts on a channel (IPC-S13), handed over by its caller part by
// part. The write lock is held one frame at a time: other calls of the channel
// go between two parts.
struct ChannelParts {
    std::string path, key, principal, program;  // the expectation's, for a channel that opens anew
    oa_ipc_server_expectation expected{};
    oa_ipc_cancellation* cancellation;
    SessionClock::time_point deadline;
    SessionClock::duration budget;
    std::shared_ptr<Channel> ch;
    std::shared_ptr<ChannelCall> call;
    size_t length, done = 0;
    uint32_t id = 0;
    bool verified = false, broken = false;
};
// Opens or finds the endpoint's channel for a request in parts.
oa_ipc_status parts_channel(ChannelParts& p, bool initial_open) {
#ifdef ABSTRACTION_IPC_TEST_HOOKS
    constexpr bool channels = false;  // the session test build serves no channels
#else
    constexpr bool channels = true;
#endif
    oa_ipc_status status = OA_IPC_TOO_LARGE;
    size_t sent = 0;
    oa_ipc_reply* reply = nullptr;  // unused: nothing is served at the opening
    if (!channels || endpoint_is_older(p.key)) return OA_IPC_TOO_LARGE;
    const auto opened = acquire_channel(p.path, p.key, p.deadline, p.cancellation, p.verified ? &p.expected : nullptr,
        nullptr, p.length, p.call->limit, p.call->one_way, true, nullptr, nullptr, initial_open, &p.ch, &reply, &sent, &status);
    if (opened != ChannelOpened::channel) return opened == ChannelOpened::older ? OA_IPC_TOO_LARGE : status;
    return p.ch->capabilities & kCapabilityContinued ? OA_IPC_OK : OA_IPC_TOO_LARGE;
}
oa_ipc_status parts_begin(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation, size_t length,
    uint32_t max_reply, bool one_way, bool initial_open, ChannelParts** out) {
    auto p = std::make_unique<ChannelParts>();
    p->path = path, p->key = key, p->cancellation = cancellation, p->deadline = deadline, p->length = length;
    p->budget = budget_of(deadline), p->call = std::make_shared<ChannelCall>(max_reply, one_way);
    p->verified = expectation != nullptr;
    if (expectation) {
        p->principal.assign(expectation->principal, expectation->principal_length);
        p->program.assign(expectation->program, expectation->program_length);
        // A version 1 caller's struct is shorter: only its own bytes are read.
        std::memcpy(&p->expected, expectation, std::min<size_t>(expectation->struct_size, sizeof p->expected));
        p->expected.principal = p->principal.data();
        p->expected.program = p->program.data();
    }
    const auto status = parts_channel(*p, initial_open);
    if (status == OA_IPC_OK) *out = p.release();
    return status;
}
// Sends the next frame: a part, or with last the ordinary frame that ends the request.
oa_ipc_status parts_send(ChannelParts* p, const unsigned char* bytes, size_t length, bool last, bool* answered) {
    *answered = false;
    if (p->broken) return OA_IPC_IO_ERROR;
    if (p->call->done.requested()) {  // refused, ended or answered early
        *answered = true;
        return OA_IPC_OK;
    }
    auto* stop = p->cancellation ? p->cancellation->state.get() : nullptr;
    oa_ipc_status status = stop && stop->requested() ? OA_IPC_CANCELLED :
        p->deadline != abstraction::local_stream::no_deadline && SessionClock::now() >= p->deadline ? OA_IPC_TIMEOUT : OA_IPC_OK;
    size_t moved = 0;
    bool undispatched = false;
    for (int attempt = 1; status == OA_IPC_OK; ++attempt) {
        const bool first = p->id == 0;
        if (send_frame(p->ch, p->call, &p->id, !last, bytes, length, p->deadline, stop, &moved, &status)) {
            const bool repeat = status != OA_IPC_OK && status != OA_IPC_TIMEOUT && status != OA_IPC_CANCELLED &&
                first && moved == 0 && attempt < kSessionAttempts;
            if (!repeat) break;
            // Nothing of the call reached a channel that had died: it ends, and
            // the call repeats on a new one, as a call of one frame does.
            write_failed(p->ch, p->id, status, 0, 0, p->budget, &undispatched);
            p->id = 0;
            p->call = std::make_shared<ChannelCall>(p->call->limit, p->call->one_way);
        } else if (attempt >= kSessionAttempts) {
            status = OA_IPC_IO_ERROR;
            break;
        }
        // The channel closed to new calls, or died, before the first part: a new one takes the call.
        status = parts_channel(*p, false);
    }
    if (status != OA_IPC_OK) {
        p->broken = true;
        return p->id ? write_failed(p->ch, p->id, status, p->done, moved, p->budget, &undispatched) : status;
    }
    p->done += length;
    return OA_IPC_OK;
}
// Ends the request with its last bytes, unless answered, and gives the outcome.
oa_ipc_status parts_end(ChannelParts* p, const unsigned char* bytes, size_t length, oa_ipc_reply** reply, size_t* sent) {
    bool answered = false, undispatched = false;
    auto status = parts_send(p, bytes, length, true, &answered);
    *sent = p->done;
    if (status != OA_IPC_OK) return status;
    // An answer before the last part: on an open channel the cancel drops the rest.
    if (answered && !p->ch->stop.requested()) send_cancel(p->ch, p->id, p->budget);
    p->broken = true;
    status = await_call(p->ch, *p->call, p->id, p->deadline, p->cancellation ? p->cancellation->state.get() : nullptr,
        p->budget, reply, sent, &undispatched);
    if (!undispatched) return status;
    // The receiver's closing marker: the call was never dispatched and may be sent again.
    *sent = 0;
    return OA_IPC_BUSY;
}
// Frees the call. One not yet ended is cancelled, answered or not, so the
// receiver stops holding its id; the cancel goes on a thread of its own, since
// it may wait for the receiver to read.
void parts_release(ChannelParts* p) {
    if (p && !p->broken && p->id && !p->ch->stop.requested()) {
        take_call(*p->ch, p->id);
        std::thread([ch = p->ch, id = p->id, budget = p->budget] { send_cancel(ch, id, budget); }).detach();
    }
    delete p;
}
}}  // namespace abstraction::ipc_core
#endif
