#ifndef ABSTRACTION_IPC_CLIENT_H
#define ABSTRACTION_IPC_CLIENT_H
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32) && defined(ABSTRACTION_IPC_SHARED)
# if defined(ABSTRACTION_IPC_BUILD)
#  define OA_IPC_API __declspec(dllexport)
# else
#  define OA_IPC_API __declspec(dllimport)
# endif
#else
# define OA_IPC_API
#endif
#ifdef __cplusplus
extern "C" {
#endif
typedef struct oa_ipc_connection oa_ipc_connection;
typedef struct oa_ipc_cancellation oa_ipc_cancellation;
typedef struct oa_ipc_runtime_selection oa_ipc_runtime_selection;
typedef int32_t oa_ipc_status;
enum { OA_IPC_OK = 0, OA_IPC_TIMEOUT = 1, OA_IPC_DISCONNECTED = 2,
       OA_IPC_IO_ERROR = 3, OA_IPC_INVALID_ARGUMENT = 4,
       OA_IPC_NO_MEMORY = 5, OA_IPC_INTERNAL_ERROR = 6, OA_IPC_CANCELLED = 7,
       OA_IPC_UNTRUSTED = 8, OA_IPC_PROOF_UNAVAILABLE = 9,
       OA_IPC_OPEN_IO_ERROR = 10, OA_IPC_TOO_LARGE = 11, OA_IPC_BUSY = 12 };
/* ABI version 1: shared native client primitives and local bootstrap. */
OA_IPC_API uint32_t oa_ipc_version(void);
/* Optional ABI-1 transport support query; missing symbol means no new features.
   A wrapper must check XPC support before passing that endpoint to an older
   library, which may otherwise interpret it as a Unix socket path. */
enum { OA_IPC_FEATURE_XPC = 1, OA_IPC_FEATURE_RUNTIME_ACTIVATION = 2,
       OA_IPC_FEATURE_SINGLE_EXCHANGE = 4, OA_IPC_FEATURE_OPEN_FAILURE = 8,
       OA_IPC_FEATURE_TIMED_CALL = 16, OA_IPC_FEATURE_CALLER_BUDGET = 32,
       OA_IPC_FEATURE_RUNTIME_SIGNER = 64, OA_IPC_FEATURE_CONTINUED = 128 };
OA_IPC_API uint32_t oa_ipc_features(void);
/* Accepted by every timeout_ms entry point. Zero still expires immediately.
   A library without FEATURE_CALLER_BUDGET reads NO_BUDGET as about 49.7 days. */
#define OA_IPC_NO_BUDGET UINT32_MAX
/* Additive ABI-1 bootstrap extension; no connection or service activation.
   required receives byte size INCLUDING trailing NUL. Query with NULL,0.
   On success a supplied buffer contains that NUL-terminated endpoint; the
   caller owns all memory. Insufficient capacity returns INVALID_ARGUMENT and
   leaves buffer untouched, with required updated. Other failures set required
   to zero. Nonzero capacity requires buffer; required must be non-NULL.
   Each call observes current environment/process identity independently;
   macOS returns the installed LaunchAgent's fixed XPC name and ignores the
   environment override. If configuration changes between query and copy, retry using the new size.
   Keep environment mutation synchronized with callers. */
OA_IPC_API oa_ipc_status oa_ipc_runtime_endpoint(char* buffer, size_t capacity,
                                               size_t* required);
/* Establish ONE monotonic deadline, consumed by connect and every later I/O.
   endpoint is an explicit byte span (no embedded NUL). Windows accepts local
   ASCII named-pipe paths only; POSIX accepts Unix socket filesystem paths.
   xpc:service endpoints require the framed oa_ipc_session_call entry point;
   raw stream open returns INVALID_ARGUMENT for that endpoint kind.
   On failure *out is NULL. timeout_ms=0 expires immediately. */
OA_IPC_API oa_ipc_status oa_ipc_open(const char* endpoint, size_t length,
                                    uint32_t timeout_ms, oa_ipc_connection** out);
/* Additive ABI-1 cancellation extension. A signal is monotonic and may be
   shared by multiple connections. Signal is idempotent and thread-safe.
   Release must not race calls using the same cancellation handle. Connections
   retain the native signal independently once open_cancelable returns.
   NULL signals mean uncancelable. Waiting cancellation does not cancel work
   already accepted by a peer; reconcile uncertain submissions explicitly. */
OA_IPC_API oa_ipc_status oa_ipc_cancellation_create(oa_ipc_cancellation** out);
OA_IPC_API void oa_ipc_cancellation_signal(oa_ipc_cancellation*);
OA_IPC_API void oa_ipc_cancellation_release(oa_ipc_cancellation*);
OA_IPC_API oa_ipc_status oa_ipc_open_cancelable(const char* endpoint, size_t length,
    uint32_t timeout_ms, oa_ipc_cancellation*, oa_ipc_connection** out);
/* Additive ABI-1 verified-open extension. Independent caller/installation
   evidence; never derive it from a server's response or provider identifier.
   principal is a Windows SID (kind=1) or decimal POSIX uid (kind=2).
   program is the absolute executable image path (UTF-8 on Windows, filesystem
   bytes on POSIX). Byte spans exclude NUL; embedded NUL is refused. Windows
   paths must be local drive-absolute paths. The running image is bound to the
   program by file identity (volume and file ID, or st_dev and st_ino), after
   the principal check. Paths describe OS process identity, not signed code.
   Version 1 requires struct_size=OA_IPC_SERVER_EXPECTATION_V1_SIZE or more and
   version=1, and reads only the version 1 fields. Version 2 requires
   struct_size=sizeof(oa_ipc_server_expectation) and version=2, and adds
   require_runtime_signer: nonzero asks for this account's OpenAbstractions
   runtime, whose image is checked by its publisher once per server process
   instance, as runtime activation checks it. A library that reads the field
   reports OA_IPC_FEATURE_RUNTIME_SIGNER; send version 2 only to such a library.
   On Linux this library reads no signature file yet: it writes one log line per
   server process and refuses nothing. oa_ipc_selected_server answers version 1.
   Input spans are copied during open and need only remain valid for that call.
   A Windows retained process handle binds PID, creation time, image and primary
   token SID. Linux requires SO_PEERPIDFD and rechecks the retained image.
   macOS/unsupported kernels return PROOF_UNAVAILABLE. No weaker fallback.
   On refusal *out=NULL and no application byte is sent. Verified connections
   retain/recheck evidence before I/O and after reads, within the same waiting
   budget. Existing open functions retain their unverified compatibility mode. */
enum { OA_IPC_PRINCIPAL_WINDOWS_SID = 1, OA_IPC_PRINCIPAL_POSIX_UID = 2 };
/* Optional additive ABI-1 current-process principal query. This reads the
   process primary-token SID on Windows or effective uid on POSIX; it supplies
   no peer/server trust or authority, connects nowhere and activates nothing.
   kind and required must be non-NULL. Query with NULL,0; required includes the
   trailing NUL. On OK, kind is WINDOWS_SID or POSIX_UID and the supplied buffer
   contains the principal. Caller owns all memory. Insufficient capacity leaves
   buffer untouched and updates required; all failures set kind=0 and other
   failures set required=0. Null/capacity combinations follow runtime_endpoint.
   Calls independently observe the current process; retry a changed size.
   An older library may lack this export: bindings must report PROOF_UNAVAILABLE
   without an OS/shell fallback. */
OA_IPC_API oa_ipc_status oa_ipc_current_principal(uint32_t* kind, char* buffer,
                                                size_t capacity, size_t* required);
typedef struct oa_ipc_server_expectation {
    uint32_t struct_size;
    uint32_t version;
    uint32_t principal_kind;
    uint32_t reserved;
    const char* principal;
    size_t principal_length;
    const char* program;
    size_t program_length;
    uint32_t require_runtime_signer; /* version 2 */
    uint32_t reserved2;              /* version 2; zero */
} oa_ipc_server_expectation;
#define OA_IPC_SERVER_EXPECTATION_V1_SIZE (offsetof(oa_ipc_server_expectation, require_runtime_signer))
/* Select independent installed-runtime identity, without connecting or activating.
   The returned immutable snapshot owns its strings. Its expectation remains valid
   until release and may be passed to open_verified, which copies it.
   Windows reads the exact registered MSI product under the current account;
   Linux reads the loaded user runtime unit through a bounded native manager
   query and selects its executable/current uid. macOS validates the per-user
   LaunchAgent with native property-list parsing and selects its fixed XPC
   service, executable and current uid. Missing/ambiguous installation is
   UNTRUSTED. Unsupported platform facilities are PROOF_UNAVAILABLE.
   No endpoint environment override supplies trust.
   Cancellation/deadline are checked around synchronous OS metadata calls; those
   native calls cannot be interrupted individually. Failure sets *out=NULL. */
OA_IPC_API oa_ipc_status oa_ipc_select_runtime(uint32_t timeout_ms,
    oa_ipc_cancellation*, oa_ipc_runtime_selection** out);
OA_IPC_API const oa_ipc_server_expectation* oa_ipc_selected_server(
    const oa_ipc_runtime_selection*);
OA_IPC_API void oa_ipc_runtime_selection_release(oa_ipc_runtime_selection*);
/* Additive ABI-1 installed bootstrap. Copies the expectation, independently
   reselects the current installation/account and holds its current file identity
   across one owned `start --timeout` child. No historical file pin is implied.
   Environment endpoint overrides, unsupported proof and nonordinary callers
   refuse. timeout_ms is one budget; cancellation never stops a running runtime.
   outcome must be non-NULL and is initialized to NONE before effects. Values
   are meaningful only with OA_IPC_OK and establish no peer readiness/ownership.
   A normal verified resolver retry is required after COMPLETED or PRESENT. */
enum {
    OA_IPC_ACTIVATION_NONE = 0,
    OA_IPC_ACTIVATION_REQUEST_COMPLETED = 1,
    OA_IPC_ACTIVATION_ENDPOINT_PRESENT = 2,
    OA_IPC_ACTIVATION_UPGRADE_IN_PROGRESS = 3,
    OA_IPC_ACTIVATION_REFUSED = 4
};
OA_IPC_API oa_ipc_status oa_ipc_activate_runtime(const oa_ipc_server_expectation* expected,
    uint32_t timeout_ms, oa_ipc_cancellation*, int32_t* outcome);
OA_IPC_API oa_ipc_status oa_ipc_open_verified(const char* endpoint, size_t length,
    uint32_t timeout_ms, oa_ipc_cancellation*,
    const oa_ipc_server_expectation*, oa_ipc_connection** out);

/* Write all bytes or return failure and the confirmed completed prefix.
   On cancellation an additional prefix may have reached the peer; the count
   is not proof of the total received by it. Never retry
   the whole message after a partial write. Empty writes permit NULL bytes.
   I/O failure is terminal. A connection must not be used concurrently. */
OA_IPC_API oa_ipc_status oa_ipc_write(oa_ipc_connection*, const void* bytes,
                                     size_t length, size_t* transferred);
/* Read at least one byte on success. capacity must be positive; buffer and
   transferred are caller-owned. EOF is DISCONNECTED. Invalid arguments do not
   perform I/O. All functions catch C++ exceptions before returning to C. */
OA_IPC_API oa_ipc_status oa_ipc_read(oa_ipc_connection*, void* buffer,
                                    size_t capacity, size_t* transferred);
/* NULL is allowed. Frees in the allocating library; other uses of the handle
   after close, or pointers not returned by open, are invalid. */
OA_IPC_API void oa_ipc_close(oa_ipc_connection*);

/* Additive ABI-1 session extension: one framed call through a session
   (listen/FRAMING.md "Sessions"). The library keeps a process-wide pool of
   connections per endpoint and server expectation (NULL: unverified), at most
   four idle for ten seconds each. A verified connection keeps rechecking the
   server's evidence before and after every read, as open_verified does.
   timeout_ms and the cancellation apply to this call alone; a call that fails,
   expires or is cancelled closes its connection. flags: 0 for an exchange,
   OA_IPC_CALL_ONE_WAY for a one-way frame (no reply). Combine
   OA_IPC_CALL_SINGLE_EXCHANGE (requires FEATURE_SINGLE_EXCHANGE) to use a fresh
   connection directly, without session negotiation, pooling or replay.
   An endpoint that answers
   a session request as single-exchange, or closes it unanswered, is served one
   connection per call for 30 seconds. Use it only where the server answers or
   closes an oversized header; a server that does neither makes the call wait
   for its deadline.
   On macOS, xpc:service uses authenticated message exchange through the shared
   Darwin transport. A server expectation is required. Its trusted program file
   supplies the designated code requirement; the peer must also satisfy the
   expected principal and program path. Each call currently opens a fresh XPC
   session. Other platforms return PROOF_UNAVAILABLE for xpc: endpoints.
   On success an exchange sets *reply (release with oa_ipc_reply_release); a
   one-way call sets it to NULL. *sent receives the request bytes written to a
   connection that was never reported closed before reading them; a failure
   with *sent equal to the frame length may have reached the server. This counts
   payload bytes only: zero never proves an empty request was not delivered.
   A request
   the server announced it did not read (closing marker) is repeated once on a
   new connection within the same budget. Payloads use the low 30 length bits.
   An explicit receiver caller-proof refusal is terminal and returns
   PROOF_UNAVAILABLE with no reply; status 9 also covers locally unavailable
   proof facilities. */
/* With FEATURE_OPEN_FAILURE, REPORT_OPEN_FAILURE opts into OPEN_IO_ERROR only
   when the initial native stream open fails with IO_ERROR before any protocol
   write attempt. All later negotiation/fallback/reused/write/read failures keep
   their existing status. XPC never supplies this classification. Calls without
   this flag retain statuses 0..9. The confirmed payload count is unchanged. */
/* FEATURE_CONTINUED: CALL_CONTINUED sends a request past ipc_default_max_frame
   bytes as parts of that size (IPC-S13), copying none, on a channel or XPC
   server that answered capability_continued, with sessions or without; to
   another endpoint nothing is sent: TOO_LARGE, *sent 0 (BUSY if a channel is
   declined for now). A stop between parts cancels the call. Such a request is
   never retimed. oa_ipc_call_begin opens the same call for a caller that hands
   over its request part by part: each oa_ipc_call_part takes exactly
   ipc_default_max_frame bytes, and oa_ipc_call_end the last 1 to that many,
   waits and answers as oa_ipc_session_call. The budget, the cancellation (valid
   until release) and flags given to begin bound the whole call. A part that
   finds the call answered already sets *answered and sends nothing; end then
   sends nothing and returns that answer. One function at a time per call, and
   none after end: either is INVALID_ARGUMENT. release frees the call and
   cancels one not yet ended. BUSY from end means nothing ran: a caller that
   kept every byte may send the request again; CALL_CONTINUED does so itself. */
enum { OA_IPC_CALL_ONE_WAY = 1, OA_IPC_CALL_SINGLE_EXCHANGE = 2,
       OA_IPC_CALL_REPORT_OPEN_FAILURE = 4, OA_IPC_CALL_CONTINUED = 8 };
/* An endpoint may refuse a request before dispatch: TOO_LARGE when the memory
   its content takes is more than the caller's whole share, BUSY when it does
   not take the request now; a BUSY call may be sent again. Each means the call
   was never dispatched, and *sent is zero. */
typedef struct oa_ipc_reply oa_ipc_reply;
typedef struct oa_ipc_call oa_ipc_call;
OA_IPC_API oa_ipc_status oa_ipc_call_begin(const char* endpoint, size_t length, uint32_t timeout_ms,
    oa_ipc_cancellation*, const oa_ipc_server_expectation*, size_t frame_length, uint32_t max_reply,
    uint32_t flags, oa_ipc_call** out);
OA_IPC_API oa_ipc_status oa_ipc_call_part(oa_ipc_call*, const void* part, size_t length, uint8_t* answered);
OA_IPC_API oa_ipc_status oa_ipc_call_end(oa_ipc_call*, const void* last, size_t length,
    oa_ipc_reply** reply, size_t* sent);
OA_IPC_API void oa_ipc_call_release(oa_ipc_call*);
OA_IPC_API oa_ipc_status oa_ipc_session_call(const char* endpoint, size_t length,
    uint32_t timeout_ms, oa_ipc_cancellation*, const oa_ipc_server_expectation*,
    const void* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_reply** reply, size_t* sent);
/* Rebuild the caller's frame with timeout_ms equal to remaining_ms. The
   caller owns the returned bytes until the timed call returns. A nonzero
   status stops the call before writing the request. */
typedef oa_ipc_status (*oa_ipc_retime_fn)(void* context, uint32_t remaining_ms,
    const void** frame, size_t* frame_length);
/* Optional ABI-1 extension (OA_IPC_FEATURE_TIMED_CALL). A hello answer with
   capability bit 0 calls retime immediately before each budgeted request.
   A call with OA_IPC_NO_BUDGET sends the original frame without retime.
   Older peers and paths without a capability answer receive the original
   frame. A NULL retime selects oa_ipc_session_call.
   *sent counts the actual request payload bytes, including retimed bytes. */
OA_IPC_API oa_ipc_status oa_ipc_session_call_timed(const char* endpoint, size_t length,
    uint32_t timeout_ms, oa_ipc_cancellation*, const oa_ipc_server_expectation*,
    const void* frame, size_t frame_length, uint32_t max_reply, uint32_t flags,
    oa_ipc_retime_fn retime, void* retime_context,
    oa_ipc_reply** reply, size_t* sent);
/* The reply payload and its length; valid until release. NULL is allowed. */
OA_IPC_API const unsigned char* oa_ipc_reply_data(const oa_ipc_reply*, size_t* length);
OA_IPC_API void oa_ipc_reply_release(oa_ipc_reply*);
#ifdef __cplusplus
}
#endif
#endif
