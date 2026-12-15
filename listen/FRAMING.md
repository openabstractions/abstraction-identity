# Explicit bounded frames

`FramedCall.RetainProcess` derives an independently owned native Binding from
the admitted call under its Close/cancellation lock. Request or pooled-session
retirement leaves this pin usable. Its consumer closes it and requires Alive,
the current Peer/Check and the original EvidenceValidUntil for a live lease.
Historical Peer after exit supplies no live lease. A transport without an
independent retention primitive refuses; the method never opens a caller PID.

This is a separate byte-stream protocol from legacy newline-delimited endpoints. Providers opt into a distinct framed endpoint. Neither side guesses a format, retries a legacy endpoint, or silently falls back. The payload is opaque; schemas/generated bindings define its meaning.

Each frame is exactly a four-byte unsigned big-endian payload length followed by that many bytes. Length excludes the header. Zero length is valid. Multiline text, NUL and all other byte values are preserved. The wire payload ceiling is `0x3FFFFFFF` bytes; configured maxima above it use that ceiling. Limits apply independently to request and response. The default maximum is 1,048,576 bytes; zero-valued maximum options select that default. Outgoing oversize is refused before connecting or sending; incoming oversize is refused after its fixed header and before payload allocation. EOF inside either header or body is an error. No partial frame reaches a handler.

A single-exchange connection carries one request and at most one response: response correlation is by that connection. There is no automatic retry or resending after partial failure. A channel (below) carries concurrent calls on one connection; a session carries several exchanges in sequence.

## Channels

Measured 2026-12-12 (`decisions/RULING-2026-12-12-ipc-transport.md`): opening a connection and binding the caller is about 95% of a call that opens its own. A Go `FrameClient` therefore places every call through the local platform dialer on its endpoint's channel, which the process opens at its first call and keeps (ipc CONTRACT.md `IPC-S7` to `IPC-S10`).

The client sends `0xBFFFFFFE` alone; a channel receiver answers `0xA0000000` with its capabilities and binds the caller once. Requests are a word (bit 31, bit 30 one-way, length), a call id and a body; ids increase. Replies are a word (bit 31, length), the call id and a body. Controls from `0xFFFFFFF0` up carry a call id: cancel (client), ended without reply, caller-proof refusal and the closing marker with the last dispatched id (receiver). Calls run concurrently, at most 64 in flight.

`Sessions(listener, SessionOptions)` serves channels: each call arrives from `Accept` as its own `Conn`, and `ReceiveFramed`, `Reply`, `WaitContext` and `Close` serve it unchanged. `ReceiveFramed` checks the need against the channel's binding for every call; a refusal ends that call only. A client cancel ends the call's `WaitContext`, and its `Reply` reports the caller closed. A handler's `Close` without a reply sends the ended control, which the client reads as a lost reply. The channel retires at its idle limit, its binding's age or evidence expiry, or to admit another; calls above the marker's id repeat on a new channel. A receiver that predates channels refuses the opening word as oversized; the client then uses the older forms with it for 30 seconds.

`SessionOptions.Requests` is the `RequestTable` that counts requests against their caller (`IPC-F2`). `FramedCall.Weigh` counts the memory the request's decoding takes, or refuses the call; a service calls it before it decodes. `FramedCall.KeepRequest` hands the count to an operation that keeps the content past `Close`. A client sends at most 1 MiB unless its `MaxFrame` is set, and reads a refusal as `ErrFrameTooLarge` or `ErrRequestBusy`. A refusal with number 2 also answers a request that failed its recheck before dispatch, and the receiver's log names the cause.

When the listener closes, each open channel closes its connection at once. Calls still in flight on that channel fail with a closed connection, and the endpoint admits no new dials. The binding and its slot stay held until each dispatched call closes.

A request longer than the client's frame maximum travels in parts on its call (ipc CONTRACT.md `IPC-S13`). A listener with `SessionOptions.ContinuedRequests` answers `CapabilityContinued` to a channel opening, and its handlers receive with `ReceiveFramedContinued`: such a call's `Frame` is nil, `Continued` reports true and `Request` reads the parts in order, straight from the channel, under the stalled-I/O clock. The channel's reader offers one part at a time and reads on once the handler has taken it. `Request` returns `io.EOF` only after the ending request's last byte; a cancelled call, an ended channel or a stalled sender ends it with another error, and the handler takes nothing. A handler that receives with `ReceiveFramed` refuses a request in parts with number 1 at its first part. A client sends parts of `requestLimit` bytes, with other calls' words between them, and sends nothing of the request to a receiver without the bit: the call returns `ErrFrameTooLarge` with `ErrRequestNotSent`.

On Windows, every pipe end `listen` returns (`Accept`, `Dial`, `HandedPipe`) writes through its own overlapped operation while reads stay on Go's poller: Go's `os.File` keeps one offset for both directions of a pipe. One goroutine may read while another writes, as `net.Conn` promises; `TestPipeEndsReadWhileTheyWrite` checks it. An idle channel waits in the kernel and wakes nothing.

## [Sessions](https://openabstractions.github.io/reference.html#concept-identity.frame-sessions)

Measured 2026-09-17 (`research/inference/MEASURED.txt`): opening and binding a connection is most of a call's cost, about 400 µs on Windows pipes against 34 µs for an exchange on a bound connection. A session keeps the connection for later calls.

Header bits: in a session every header's bit 31 is set. Bit 30 on a request marks a one-way frame. Bits 0–29 are the length. The value `0xFFFFFFFF` is the closing marker. Lengths are unchanged: every limit is below 2^30.

1. **Opening.** On a new connection the client sends only a request header with bit 31 set, then reads a four-byte answer before sending the body. `0x80000000` accepts a session. `0x00000000` declines it for now, and `0x40000000` says this endpoint serves one exchange per connection; after either the client sends the body and the exchange completes exactly as a single exchange, with a plain response header and EOF. A server built before sessions refuses the header as oversized and closes the connection before any body is sent, so nothing was dispatched: the client repeats the call as a single exchange on a new connection, and treats the endpoint as single-exchange for 30 seconds. A server that neither answers nor closes makes the first call wait for its deadline, so a client asks for sessions only where the server is known to answer: Go `FrameClient.Sessions`, which the runtime resolver client sets.
2. **Requests.** After acceptance the client sends the body. Later requests on the session are one header (bit 31 set) and body. Requests are sequential; bytes sent before the previous response are a protocol violation and end the session.
3. **Identity.** The server binds the connection once. For every request it rechecks that binding and checks the service's need against it, as `ReceiveFramed` does for a single exchange, before the body is read. An unmet caller-proof requirement produces the terminal refusal below and ends the connection. A request whose body finishes after the binding's maximum age is refused before dispatch. A client verifying its server rechecks the server's evidence before and after each read of every call, as today.
4. **Responses.** A response header's bit 31 says the session continues; clear, the server closes after the response. A one-way request completes with the header `0x80000000` (or `0x00000000`, closing) and no payload; a payload is an error. An exchange the server does not answer ends the connection, so its client sees EOF as it would on a single exchange.
5. **Retirement.** A server retires an idle session after `SessionOptions.Idle` (30 s), when its binding reaches `SessionOptions.MaxAge` (five minutes by default and at most five minutes), when captured evidence expires sooner, or to admit a new one beyond `MaxSessions` (64). A cancelled exchange counts against `MaxSessions` until its handler returns. A reused Windows Authenticode verdict retains its original five-minute deadline. The server sends the closing marker when it has read no byte of a next request. After the marker it dispatches nothing more from that connection. A request that has begun when retirement wins ends with the connection; it receives no marker that could authorize replay. A call accepted before binding expiry may finish its response, then the session retires. A client that reads the marker in place of an answer knows its request was not dispatched and repeats it on a new connection. A client discards a pooled connection that has bytes waiting or has ended, and keeps a connection idle at most 10 s, fewer than four per endpoint and server expectation.
6. **Waiting.** Each call keeps its own deadline and cancellation. A call cancelled or expired mid-exchange closes its connection; it is never returned to the pool. A failure after the complete request was written is reported, never retried: acceptance may be unknown, as on a single exchange. An incomplete request write can be retried on a new connection.

Go `Sessions(listener, SessionOptions)` wraps a listener: each exchange arrives from `Accept` as its own `Conn`, and `ReceiveFramed`, `Reply` and `Close` serve it unchanged. A connection whose first byte does not have bit 7 set is delivered unchanged, with that byte replayed. `ReceiveFramed` on a listener without sessions answers a session request with `0x40000000` and serves it once.

### Caller-proof refusal

After reading the request header, `ReceiveFramed` checks the receiver's caller-proof requirement before reading or interpreting the application body. An unmet requirement emits the response control word `0xFFFFFFFE`, followed by exactly two bytes, then closes the connection. The first byte is an attribute token: `0` unavailable, `1` user, `2` process, `3` path, `4` package, `5` code. The second is the required proof rung from identity's fixed ladder: `0` unavailable, `1` claimed, `2` invalid, `3` unsigned, `4` unmet, `5` pid, `6` bound, `7` kernel, `8` signed. The pair is either `0,0` or two recognized nonzero tokens. Observed proof, platform explanation and caller values never cross this boundary. The same control applies to single exchanges, session opening, later session calls and one-way calls. It is distinct from session retirement's `0xFFFFFFFF`: clients close after refusal and never replay that request.

Clients require all six bytes and validate both tokens before reporting caller-proof refusal. A truncated or malformed control is a transport/protocol failure; EOF alone remains unresolved transport loss. Go returns `ProofRefusal`, matching `ErrCallerProofUnmet` and `identity.ErrNotProven`. This describes a receiver's refusal, not independently verified caller evidence at the client. The native C transport maps it to `OA_IPC_PROOF_UNAVAILABLE`. An older stream client rejects the high header as oversized or treats one-way response bytes as unexpected; an older server still closes without a marker. XPC sends `status=refused, reason=unmet_proof` with the same fixed tokens for that request, including one-way calls. Older XPC clients treat the refusal as untrusted. Other identity errors and application failures retain their existing outcomes.

`WriteFrame` sends one frame and waits for the peer to close without sending response bytes, except the fixed caller-proof refusal above. Other response bytes are an error. Providers close the authenticated call after dispatch. Waiting for EOF prevents an immediate Windows close from discarding queued request bytes. Successful one-way completion means submission only: EOF can still follow an older server's identity refusal or application failure. It does not acknowledge acceptance, execution, durable storage, or remote success.

`ExchangeFrame` sends a request and reads exactly one response frame, then closes its connection. `FramedCall.Reply` sends exactly one response and waits for the client to close, draining Windows writes without an extra acknowledgement byte. The provider must then close the call. A repeated Reply call returns the first result and never emits a second response. Additional request/response frames are unsupported. Trailing bytes received while waiting for EOF are an error; clients do not promise to inspect bytes beyond the first complete exchange response.

Every Go call reports `ErrRequestNotSent` beside `ErrFrameTooLarge` or
`ErrRequestBusy` when the request itself was refused; `ErrFrameTooLarge` alone
is a reply over the caller's maximum (`IPC-D4`).
Go calls through an explicit custom `FrameClient.Dialer` classify delivery
failures through `errors.Is`: `ErrRequestNotSent` proves failure before any
application-frame write attempt; `ErrRequestUncertain` means a write was
attempted and no authoritative answer arrived. Zero-byte failed writes,
partial writes, cancellation, timeouts and lost or malformed transport replies
remain uncertain. Complete caller-proof refusals keep their existing type.
The underlying error and context cause remain available. Absence of either
marker proves nothing about delivery, including errors decoding a returned
application reply. A complete response frame is returned opaquely to generated
decoding even when cancellation races its final bytes; cancellation after that
completion cannot discard an authoritative service answer. An incomplete or
failed read remains uncertain. These classifications grant no replay permission and add no
retry. Native, session and message transports retain their existing errors.

## APIs and lifetime

`FramedCall.MatchStartedProcess` composes ID-M5's live launched-occurrence and
trusted sealed-generation check with the actual native message this call owns.
It synchronizes with call Close and checks cancellation/message completion
before returning. It exposes no raw XPC request and changes no Caller proof.
Streams and message transports without that native operation return
`identity.ErrNoBinding`; they do not infer process identity from frame DATA.

### macOS message endpoints

An explicit `xpc:service-name` endpoint carries complete frame payloads in XPC
messages. Go listening requires cgo and a launchd Mach-service registration.
Client authentication uses public APIs available from macOS 12. Unsupported
builds refuse the endpoint. Current source can select an installed macOS runtime
from the current account's installation database and compose its registered XPC
service endpoints. The published 0.2.0 package contains earlier transport code.

The client supplies independent expected runtime executable and user evidence.
A bootstrap containing a protocol version and random challenge establishes a
verified reply, anonymous endpoint and generation before any capability payload
is sent. The configured executable supplies the code requirement and must come
from a trusted installation. Every operation carries its generation and receives
fresh sender validation. Ad-hoc code validity supplies no trusted-publisher claim.
For interpreted clients the process evidence identifies the interpreter. A
Python script does not acquire its own application identity from this transport.

`ReceiveFramed` checks a request-scoped binding before exposing the payload to a
handler. Disconnection invalidates that request. Capability authorization remains
the handler's responsibility. A cancelled call can have unknown acceptance and
must not be retried automatically. One-way completion acknowledges transport
handling; it makes no durability or execution promise.

Go `FrameClient` and native framed wrappers select this path by endpoint spelling.
The native C entry point is `oa_ipc_session_call`. Each call currently creates a
fresh authenticated session. Stream reads/writes, legacy line receivers and Go
process-instance server pins are unsupported on this path. Existing stream
framing and pooling retain the behavior described above.

Native wrappers require the XPC bit from `oa_ipc_features()` before routing this
endpoint. An absent feature query in an older ABI-1 library means unsupported;
the wrapper must not send a payload through that library's socket implementation.
Bun currently refuses XPC because its binding cannot enforce server expectations.

The bootstrap connection owns the anonymous session lifetime. A same-PID
`exec` replacement that recovers the endpoint and generation through an
external test broker receives `Connection invalid` before a frame reaches
`ReceiveFramed`; see `research/macos-xpc-exec-proof.md`. Separate executable
endpoint transfer is also refused. These checks were executed on macOS 26.6.2;
older supported releases have compile and availability coverage rather than
equivalent runtime evidence.

### Shared API

`ListenFramed(endpoint, need)` checks the selected transport's identity ceiling
before opening the listener. `CanEver(endpoint, need)` performs that check alone.
Both use the common [`identity.Limits.CanEver`](https://openabstractions.github.io/reference.html#concept-identity.proof-limits) comparison. Unsupported transports
and unavailable evidence are explicit errors. Each received request still uses
`Binding.Check`; a startup check cannot establish an individual caller's identity.
Legacy `identity.CanEver(need)` continues to describe the default stream transport.

C++ `<abstraction/ipc/frame.hpp>` supplies `FrameTransport(endpoint, timeout_ms=0, max_frame=1048576)`. `write_frame(std::string_view)` and `exchange_frame(std::string_view)` use the existing shared C ABI underneath; the former fits generated templated client transports. Errors throw `FrameError` with its transport `Status`; size failures use invalid_argument. At the C++, Python and Rust client bindings, zero leaves the configured budget unset, and an absolute caller deadline supplies the budget when present. A signed C++ configuration expires when negative and refuses a positive value above `UINT32_MAX`. The ABI-1 C timeout argument still expires at zero. The bindings pass `OA_IPC_NO_BUDGET` (`UINT32_MAX`) for an unbudgeted call. `OA_IPC_FEATURE_CALLER_BUDGET` signals native support. Older libraries accept the value as a long local limit, and the bindings skip retiming in that case.

Ordinary native bindings require `OA_IPC_FEATURE_SINGLE_EXCHANGE=4` and select
`OA_IPC_CALL_SINGLE_EXCHANGE=2` on ABI-1 `oa_ipc_session_call`, combined with the
existing one-way flag when needed. The shared native single-exchange path owns
framing, response allocation bounds, proof refusal, deadline and cancellation.
It opens a fresh connection before consulting any session pool and never
negotiates or replays that call. Explicit sessions and XPC retain their existing
semantics. Older native libraries lacking the feature are refused before I/O.
The ABI's confirmed `sent` count excludes the header: zero cannot prove an empty
request was not delivered. Empty-request failure remains acceptance-unknown and
does not permit activation or resend. The native ABI reports caller-proof
refusal as `ProofUnavailable`; it exposes no attribute/required-proof detail
tokens to language wrappers.

The optional native `OA_IPC_FEATURE_OPEN_FAILURE=8` supports flag
`OA_IPC_CALL_REPORT_OPEN_FAILURE=4`: a confirmed initial stream-open I/O failure
before any protocol write attempt returns `OA_IPC_OPEN_IO_ERROR=10`. Existing
flags retain statuses 0..9. Once the call has attempted negotiation or any
write, or used a pooled connection, subsequent opens cannot acquire that status.
XPC supplies no such classification. Facade's automatic cold-start path uses
this affirmative phase evidence; zero transferred bytes supplies no permission
to activate or replay. Older libraries can still perform supported exchanges
without supplying open-phase evidence.

Go `FrameClient{Endpoint, Timeout, MaxFrame}` has `WriteFrame`, `ExchangeFrame`, and context variants `WriteFrameContext`/`ExchangeFrameContext`. The call's context deadline supplies its budget. Without one, `Timeout` supplies the budget when configured. Zero leaves it unset and a negative duration expires immediately. The budget spans dialing, sending, response reading and EOF completion without restarting per read. A capable session carries the budget's remainder in `timeout_ms` when one exists. Cancellation closes connections and unblocks platform I/O. The Windows framed dialer retries a busy pipe under that context; existing Dial retains its legacy behavior. Native endpoint spelling remains subject to the byte runtime's platform rules (C++ Windows ASCII local pipes; Go local Windows pipes).

`ReceiveFramed(ctx, conn, need, maxFrame)` takes ownership of an accepted identity connection. It returns either an authenticated `FramedCall` or nil plus an error, closing the connection on failure. It uses the context's deadline, or five seconds when absent. After reading only the fixed header (needed by Windows identity binding), it calls existing Bind and Check against the supplied need before allocating/reading the payload. It makes no stronger identity claim than those checks. Malformed, truncated, expired and identity-refused requests never expose a frame.

The call exposes immutable Frame and Caller, plus Recheck, Reply and Close. Close is idempotent and releases both binding and connection. A context cancellation ends the call's I/O. A single-exchange call closes as before. A session exchange then refuses Read, Write and SetDeadline but keeps its session, binding and `MaxSessions` slot until Close, which the handler makes when it returns (IPC-A11); its peer sees the connection end at that Close. [Binding](https://openabstractions.github.io/reference.html#concept-identity.peer-binding) checks and resource release are serialized. A service that delays action should Recheck and honor its own context. Cancellation cannot preempt arbitrary application handler work. Callers must not mutate Frame/Caller or perform multiple concurrent Reply operations with different intended responses. The framing layer does not authorize capabilities or declare provider persistence.

### Caller-owned byte streams

Python `abstraction.ipc.stream.read_frame_from(read, limit=1048576)` and
`write_frame_to(write, frame, limit=1048576)` share the same IPC-F1 four-byte
big-endian length and bounded body. The callbacks read at most the requested
byte count and report each write's accepted count. JavaScript
`@openabstractions/ipc/stream` supplies asynchronous `readFrameFrom` and
`writeFrameTo` with those callback shapes; `framesFrom` adapts an async byte
iterable to the same reader. Helpers return `None`/`null` only for clean EOF
before a new header, preserving an empty body as bytes. Partial headers/bodies,
invalid progress and oversized bodies fail. The complete outgoing body is
checked before writing any header byte. The default limit is generated IPC-F1's
1 MiB; explicit limits obey the existing generated client ceiling.

These helpers supply byte framing on I/O already owned and authenticated by the
caller. That owner serializes outgoing frames, supplies cancellation/deadlines,
and retires the channel after an error. A partial transfer never permits replay.
The helpers open no endpoint, activate no runtime and make no identity claim.
