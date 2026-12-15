// Private to the native library: what client.cpp (connections, peer proof,
// single exchanges and sequential sessions) and channel.cpp (channels) share.
// RULING-2026-12-12-ipc-transport.md B3 splits them by concern.
#pragma once
#include <abstraction/ipc/client.h>
#include <abstraction/ipc/constants/rec.h>
#include <abstraction/ipc/framing/rec.h>
#include "local_stream.h"
#include "server_guard.h"
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#ifdef __APPLE__
#include "../../xpc_native.h"
#endif
struct oa_ipc_cancellation {
    std::shared_ptr<abstraction::local_stream::Cancellation> state =
        std::make_shared<abstraction::local_stream::Cancellation>();
#ifdef __APPLE__
    oa_xpc_cancel* xpc = nullptr;
    oa_ipc_cancellation() {
        if (oa_xpc_cancel_create(&xpc) != OA_XPC_OK) throw std::bad_alloc();
    }
    ~oa_ipc_cancellation() { oa_xpc_cancel_free(xpc); }
#endif
};
struct oa_ipc_connection {
    abstraction::local_stream::Stream stream;
    std::unique_ptr<abstraction::ipc_internal::ServerGuard> server;
    oa_ipc_status trust_status = OA_IPC_OK;
    bool timed_session = false;
    bool hello_answered = false;
    uint32_t capabilities = 0;
    oa_ipc_connection(const std::string& path, abstraction::local_stream::Deadline deadline,
        std::shared_ptr<abstraction::local_stream::Cancellation> cancellation)
        : stream(path, deadline, std::move(cancellation)) {}
};
struct oa_ipc_reply { std::vector<unsigned char> bytes; };
namespace abstraction { namespace ipc_core {
using SessionClock = abstraction::local_stream::Clock;
// The words of listen/FRAMING.md, from abstraction-ipc/framing.thrift.
namespace words = abstraction::ipc::framing;
constexpr uint32_t kSessionFlag = uint32_t(words::kSessionFlag), kOneWayFlag = uint32_t(words::kOneWayFlag),
    kLengthMask = uint32_t(words::kLengthMask), kSessionAccept = uint32_t(words::kSessionAccept),
    kSessionDecline = uint32_t(words::kSessionDecline), kSessionUnsupported = uint32_t(words::kSessionUnsupported),
    kSessionHello = uint32_t(words::kSessionHello), kHelloTags = uint32_t(words::kHelloTags),
    kHelloAccept = uint32_t(words::kHelloAccept), kHelloDecline = uint32_t(words::kHelloDecline),
    kHelloSingle = uint32_t(words::kHelloSingle), kHelloCapabilities = uint32_t(words::kHelloCapabilities),
    kCapabilityTimeout = uint32_t(words::kCapabilityTimeout), kChannelOpen = uint32_t(words::kChannelOpen),
    kControlFloor = uint32_t(words::kControlFloor), kSessionClosing = uint32_t(words::kControlClosing),
    kProofRefusal = uint32_t(words::kControlProofRefusal), kCallCancel = uint32_t(words::kControlCallCancel),
    kCallEnded = uint32_t(words::kControlCallEnded), kCallRefused = uint32_t(words::kControlCallRefused),
    kCapabilityContinued = uint32_t(words::kCapabilityContinued), kRequestPart = uint32_t(words::kControlRequestPart);
constexpr uint32_t kMaxChannelFrame = kControlFloor & kLengthMask;
// The bytes of each part of a continued request (IPC-S13): one frame of the
// default maximum, which every receiver takes.
constexpr size_t kPartBytes = size_t(abstraction::ipc::constants::kIpcDefaultMaxFrame);
constexpr int kSessionAttempts = 3;
struct Owned {
    oa_ipc_connection* c = nullptr;
    ~Owned() { oa_ipc_close(c); }
    oa_ipc_connection* release() { auto* r = c; c = nullptr; return r; }
};
uint32_t remaining_ms(SessionClock::time_point deadline);
void put_u32(unsigned char* out, uint32_t v);
uint32_t get_u32(const unsigned char* in);
oa_ipc_status write_all(oa_ipc_connection* c, const unsigned char* bytes, size_t length, size_t* moved);
oa_ipc_status read_exact(oa_ipc_connection* c, unsigned char* out, size_t length, size_t* got);
oa_ipc_status read_proof_refusal(oa_ipc_connection* c);
// The status of a size refusal's reason word; IO_ERROR for an unknown reason.
oa_ipc_status request_refusal(uint32_t reason);
inline bool is_refusal(uint32_t header) { return header == kProofRefusal || header == kCallRefused; }
// Reads the rest of a refusal control and returns its status.
oa_ipc_status read_refusal(oa_ipc_connection* c, uint32_t header);
oa_ipc_status refusal_after_write_error(oa_ipc_connection* c, oa_ipc_status write_error, bool opening_header = false);
oa_ipc_status open_for(const std::string& endpoint, SessionClock::time_point deadline, oa_ipc_cancellation* cancellation,
    const oa_ipc_server_expectation* expectation, oa_ipc_connection** out);
oa_ipc_status finish_single(oa_ipc_connection* c, uint32_t max_reply, bool one_way, oa_ipc_reply** reply);
oa_ipc_status write_request(oa_ipc_connection* c, uint32_t flags, const void* frame, size_t length, size_t* sent);
oa_ipc_status write_budgeted_request(oa_ipc_connection* c, uint32_t flags, const void* frame, size_t length,
    SessionClock::time_point deadline, oa_ipc_retime_fn retime, void* context, size_t* sent);
void mark_single(const std::string& key);
// channel.cpp: places a call on the endpoint's channel. It returns false when
// the endpoint takes the older forms; otherwise *status is the call's.
bool served_on_channel(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation,
    const unsigned char* frame, size_t frame_length, uint32_t max_reply, bool one_way,
    oa_ipc_retime_fn retime, void* retime_context, bool initial_open,
    oa_ipc_reply** reply, size_t* sent, oa_ipc_status* status);
// channel.cpp: a request in parts on the endpoint's channel (IPC-S13): begin
// finds the channel, send writes each part, end the last bytes and waits.
struct ChannelParts;
oa_ipc_status parts_begin(const std::string& path, const std::string& key, SessionClock::time_point deadline,
    oa_ipc_cancellation* cancellation, const oa_ipc_server_expectation* expectation, size_t length,
    uint32_t max_reply, bool one_way, bool initial_open, ChannelParts** out);
oa_ipc_status parts_send(ChannelParts* p, const unsigned char* bytes, size_t length, bool last, bool* answered);
oa_ipc_status parts_end(ChannelParts* p, const unsigned char* bytes, size_t length, oa_ipc_reply** reply, size_t* sent);
void parts_release(ChannelParts* p);
}}  // namespace abstraction::ipc_core
