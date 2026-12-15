# Shared Node client transport

*For transport and client-library authors writing JavaScript.*

An application calling a capability resolves a typed client through the
facade.

Install the runtime first: https://openabstractions.org/adopt.html

This development package delegates local IPC, receiving identity requirements,
bootstrap, cancellation and connection deadlines to the C ABI library it ships
with. It supports generated asynchronous clients accepting `writeFrame(Uint8Array)`
and `exchangeFrame(Uint8Array)`. Waiting cancellation preserves uncertain service
acceptance; callers reconcile using their original operation identity.

## Where the native client comes from

The client library is the application's own code: it decides which runtime the
application trusts, and that decision comes from the application rather than
from the installation being judged. This package therefore declares one
optional dependency per qualified platform,
`@openabstractions/ipc-<os>-<cpu>`, each carrying the shared C ABI library and
the Node addon built on that platform at the runtime's version.

`platform.js` holds the table. Packages exist for `win32-x64`, `linux-x64`,
`darwin-x64` and `darwin-arm64`. A platform absent from the table is refused by
name with `Status.ProofUnavailable`, before any native load, rather than
receiving an unqualified binary.

`addonPath()` resolves the Node addon: `ABSTRACTION_IPC_NODE` when it names an
absolute file, then this platform's package, then the `native/oa_ipc_node.node`
file a CMake source build installs beside these sources. `libraryPath()` in the
`/bun` subpath resolves the shared library: `ABSTRACTION_IPC_LIBRARY` when it
names an absolute file, then this platform's package. Both environment
variables are development overrides and both refuse a relative path. Neither
loader performs a working-directory search, and there are no installation
hooks.

No package is on npm yet.

Build the addon with CMake against an installed `abstraction_ipc` static prefix.
Set `NODE_INCLUDE_DIR` to official Node-API headers and, on Windows,
`NODE_IMPORT_LIBRARY` to the matching architecture's official `node.lib`.
The MSVC target delay-loads its `node.exe` imports from the already loaded
`libnode.dll` or host executable. This supports renamed Node-API hosts such as
Electron without changing DLL search paths. The addon uses Node-API version 8;
host compatibility still requires an actual load check. See
[Electron's Windows native-module guidance](https://www.electronjs.org/docs/latest/tutorial/using-native-node-modules#a-note-about-win_delay_load_hook).
Install this CMake package into its own package directory for a source build.
Its installed package metadata includes `native/oa_ipc_node.node` in the npm
file list. The source metadata keeps binaries in the optional platform packages.

`selectRuntime({timeout, deadline, cancellation})` (also `NativeConnector.selectRuntime`)
returns the installed runtime's identity from the shared C ABI selector, on a
libuv worker under the same waiting rules. It connects to nothing. No or an
ambiguous installation rejects with `Status.Untrusted`; a platform without the
facilities rejects with `Status.ProofUnavailable`. Pass the result as `server`.

`@openabstractions/ipc/path` exports `within(path, folder)`. Both arguments are
absolute paths and `folder` must already exist. It follows links at the deepest
existing folder above `path` and compares directory identity, not folded path
names. Windows uses the package's native identity addon and compares volume
serial numbers and file IDs; Linux and macOS compare the filesystem identity
reported by `stat`. A missing path is contained only when an existing ancestor
resolves to `folder` by file identity. Windows refuses UNC, device, NT object,
mapped-drive and reserved-device paths before opening them. A local reparse
point is opened for identity with identification-level security; if its final
path is off-local, that path is refused for every later identity open. Missing
components are resolved through their deepest existing parent; dangling links
and other filesystem errors reject the promise. The answer records containment
at check time; a later concurrent path change can affect the subsequent write.
Extended `\\?\X:\` drive paths retain their spelling through identity opens,
including literal trailing dots and spaces in path components.

`new FrameTransport(endpoint, {timeout:5000, deadline:null, cancellation:null})`
uses milliseconds and a monotonic `performance.now()` deadline. Defaults receive
a fresh budget for each call. An explicit deadline stays absolute. Cancellation
accepts an AbortSignal. `callScope()` returns an independent view with one budget
for a composite operation. `withWaiting()` explicitly replaces waiting policy
while preserving endpoint and limits. Both methods preserve the original binding.

Native asynchronous work copies outbound bytes, owns its connection and shares
the cancellation lifetime through completion. Frames default to 1 MiB and can
be configured up to 2 MiB, and at most 32 addon calls may be queued/in
flight. Native handles are never exposed.
At the default `maxFrame`, a request over 1 MiB fails with `Status.TooLarge` and
the code `frame_too_large`, with nothing sent. An endpoint that refuses a request
answers `Status.TooLarge` and `frame_too_large`, or `Status.Busy` and the code
`request_busy` when it does not take it now; a busy request may be sent again.
Both say the call was never dispatched. A `maxFrame` you set bounds the request.
Errors retain C ABI status and confirmed transfer count; an aborted write may
have delivered more bytes than the confirmed prefix. One-way EOF acknowledges
transport completion and supplies no durability receipt.

Node and Bun calls go through the shared C ABI. On Windows and Linux it places every
call of the process to an endpoint on one channel, opened at the first call and
bound once (listen FRAMING.md "Channels"); a receiver that predates channels
gets the session pool. `sessions:false` uses the single-exchange path: one fresh
connection per call, opaque bytes including empty frames, and no negotiation or
replay. It requires native feature `SINGLE_EXCHANGE` (bit 4) and refuses older
addons/libraries before I/O. XPC retains its existing message transport. Both bindings
pass unframed bytes to the same native owner. A failed empty request with zero
confirmed payload bytes remains acceptance-unknown; its header may have arrived.

The experimental `@openabstractions/ipc/bun` subpath provides the same framed
transport for Bun, over the library `libraryPath()` resolves. A Worker owns each synchronous C ABI
call while the caller's event loop signals its cancellation handle. Its
`sessions` option selects the same channel or fresh-call behavior as Node.
`selectRuntime()` and `runtimeEndpoint()` call the shared library's installed
selector and bootstrap query, the same ones the Node addon, C++ and Python use.
A configured server expectation is marshalled as `oa_ipc_server_expectation`
and enforced by `oa_ipc_session_call` before any application byte is sent. XPC
endpoints require an expectation and a library reporting XPC support; the
binding refuses them otherwise with `Status.ProofUnavailable`, and it never
drops a configured verification. Outside the Bun runtime every native use fails
with `Status.ProofUnavailable`. Calls are bounded to the same 32 active-operation
capacity as the Node binding. Bun execution is recorded on Windows and Linux;
macOS execution through this binding is unrecorded.

Node-API workers keep the event loop available for AbortSignal callbacks. They
use the bounded libuv worker pool; queued time consumes the same call deadline.
The source fixture verifies Windows/MSVC and Linux/GCC. Other native platforms
need execution evidence before claiming support. Package version 0.0.0 is development metadata.
