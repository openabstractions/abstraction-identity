# abstraction-identity

*For provider authors and service authors. Applications read
[For application developers](#for-application-developers).*

abstraction-identity tells a local service which program and which account is
on the other end of a connection. Each fact records how strongly the operating
system proved it.

A service that grants permissions to named applications must know the caller
really is that application. Identity verifies the connecting account and
executable before the service reads a protected request. A service that needs
executable-level proof receives no identity when the platform can prove only
the user or process.

## Example

```go
import (
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
)

var endpoint string                           // the service's endpoint
var handle func(*identity.Peer, []byte) error // the service's handler

l, err := listen.ListenFramed(endpoint, listen.Program)
if err != nil { return err } // refuses an impossible endpoint policy at startup
defer l.Close()
c, err := l.Accept()
if err != nil { return err }
defer c.Close() // also covers errors before ReceiveFramed takes ownership
call, err := listen.ReceiveFramed(ctx, c, listen.Program, listen.DefaultMaxFrame)
if err != nil { return err } // no capability frame exposed without checked proof
defer call.Close()
peer, err := call.Peer() // recheck before using the capture for an effect
if err != nil { return err }
return handle(peer, call.Frame) // application handler; never use payload identity
```

The imports are `github.com/openabstractions/abstraction-identity` and its
`listen` subpackage. `endpoint`, `ctx` and `handle` belong to the service.
[Using it](#using-it) explains each step.

## For application developers

An application does not call this layer. OA's capability services — asks,
rights, credentials, logging and the rest — call it at their own receiving
boundary, to verify who connected before reading a request. The platform
table under [Today](#today) shows the proof available on each transport.

## Words

| word | meaning |
|---|---|
| **peer** | the program on the other end: five attributes, each with a proof |
| **proof** | how hard the value would be to fake, weakest first: `none`, `claimed`, `invalid`, `unsigned`, `unmet`, `pid`, `bound`, `kernel`, `signed`. It is an assurance level in the sense of [NIST SP 800-63](https://pages.nist.gov/800-63-3/sp800-63-3.html), with a declared divergence: three levels are verdicts on a failed check; [CONTRACT.md](CONTRACT.md) says why they sit where they do |
| **claimed** | *the peer said so*; this package never produces it and has no API that accepts it |
| **bound** | read through something that ties the value to the process that connected, so no successor can take its place |
| **ceiling** | the best each attribute can reach on the running platform, known before any connection exists |
| **bind** | take the answer once at accept and refuse it afterwards rather than re-deriving it |

[CONTRACT.md](CONTRACT.md) holds the rules, and the attack tests named there
hold an implementation to it. Identity's proof level `claimed` differs from
logging's attestation standing `claimed`; see
[abstraction-logging's CONTRACT.md](https://github.com/openabstractions/abstraction-logging/blob/main/CONTRACT.md).

## Obtain

Install the runtime first: https://openabstractions.org/adopt.html

- **Go.** `go get github.com/openabstractions/abstraction-identity`. The module
  is at the repository root. One dependency, `golang.org/x/sys`. Releases use
  root-level `vX.Y.Z` tags; pin a release by adding `@vX.Y.Z` to the module path.
- **Other languages.** C++ ([cpp/](cpp/README.md)), Python ([py/](py/README.md)),
  Rust ([rust/](rust/README.md)) and Node ([javascript/](javascript/README.md))
  have shared capability-client transports in this repository. These clients
  reach a receiving service that derives the caller's identity. The receiving
  host API (`Peer`, [`Binding`](https://openabstractions.github.io/reference.html#concept-identity.peer-binding))
  is Go's `listen/`. Remote hosts use [remote/](remote/README.md).

`BindXPCRequest` and `XPCRequest` are exported only in Darwin cgo builds;
`CeilingFor` reports whether a selected transport is available on this build
and platform.

## Using it

The framed listener in the [example](#example) owns the platform-specific
capture timing and closes the binding with the call. `listen.Program` requires
kernel user/process and bound path evidence. It refuses macOS Unix sockets and
Linux kernels without `SO_PEERPIDFD` at startup. On macOS use a
launchd-registered `xpc:service-name` with a cgo build. A different explicitly
chosen policy can admit weaker evidence; the listener never lowers it on its
own. `call.Peer()` rechecks the retained binding, serializes that recheck with
`Close` and refuses missing or closed evidence.

### Ask before you serve

```go
import (
    "fmt"

    "github.com/openabstractions/abstraction-identity/listen"
)

var endpoint string // the service's endpoint
policy := listen.Program

if err := listen.CanEver(endpoint, policy); err != nil {
    return fmt.Errorf("this build cannot enforce its own permission model: %w", err)
}
```

`CanEver` compares a policy against the default native stream transport's
ceiling. For a framed endpoint use `listen.CanEver(endpoint, policy)` or
`listen.ListenFramed(endpoint, policy)`; they select XPC for `xpc:` endpoints.
A policy demanding a `signed` code identity fails on all three platforms:
Authenticode verifies a file rather than a running image, a macOS socket cannot
bind the verified image to the peer, and Linux has no signature to verify. On
Linux a policy wanting a `bound` path also fails on kernels older than 6.5,
which lack `SO_PEERPIDFD`. A service fails to start instead of discovering the
gap per connection.

### Bind a custom stream transport

For a custom stream transport, keep the accepted connection open and close
the binding first. On Windows read one bounded frame before `Bind`, then check
the binding before parsing that frame. On Unix bind on the line after accept,
before reading any bytes:

```go
import (
	"net"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

var listener *net.UnixListener // the service's own listener
var policy identity.Need       // what a caller must prove

c, err := listener.AcceptUnix()
at := time.Now()                 // the line after accept

if err != nil { return err }
defer c.Close()
b, err := identity.BindConn(c, &identity.Options{ConnectedAt: at})
if err != nil { return err }
defer b.Close() // runs before c.Close
if err := b.Check(policy); err != nil { return err } // ErrPeerMoved, not a stale answer
```

`Options.ConnectedAt` bounds pid reuse: nothing is read out of the peer's pid
unless the process behind it existed before the connection did. On macOS it
does not prevent substitution by a process that existed before the connection;
see [Today](#today).

A [binding](https://openabstractions.github.io/reference.html#concept-identity.peer-binding)
takes the answer once, at accept. `Bind` returns `ErrNoBinding` on a machine
with no primitive for it, such as a Linux kernel below 6.5.
[`Ceiling().Bindable`](https://openabstractions.github.io/reference.html#concept-identity.proof-ceiling)
says so before a connection exists.

`Binding.Peer` and `Binding.Check` recheck; `Captured` is a diagnostic snapshot
for logs and tests. Closing the owning binding makes later rechecks return
`net.ErrClosed`. `Shared` views use that same owner and their `Close` releases
nothing; finish views before closing the owner. On stream bindings, peer exit
can leave the captured identity valid; `Alive` asks about liveness separately.
XPC bindings belong to one active request. `OfHandle` and `OfConn` are one-time
lookup diagnostics with no binding to recheck; authorization code uses `Bind`.

## The proof on every value

`peer` carries five attributes — user, process, path, package, code — each
with a `Proof`:

```
windows/npipe
  user=WORKSTATION\alice (S-1-5-21-…-1001) medium-integrity     [kernel]
  process=pid 34828 started 2026-09-05T14:24:02.234+03:00       [kernel]
  path=C:\Program Files\LogViewer\LogViewer.exe                 [bound]
  package=unknown(the peer is an ordinary executable…)
  code=LogViewer Ltd (issued by Some CA)                        [bound]
```

A value is read together with its proof:

```go
import identity "github.com/openabstractions/abstraction-identity"

var peer *identity.Peer // from call.Peer() in the example above

path, err := peer.Path.AtLeast(identity.ProofBound) // err, and no value, if weaker
```

`claimed` exists so that a service tempted to read an `owner` field out of the
request payload has somewhere to look and be told no. `invalid`, `unsigned` and
`unmet` are verdicts: the platform examined a signature and did not accept it.
Only `Code` lands on them.

## Today

**Native stream profile.** `listen/` is the local listener the services above it share.

| | Windows (npipe) | macOS (unix) | Linux (unix) |
| --- | --- | --- | --- |
| user | `kernel` | `kernel` | `kernel` |
| process | `kernel` | `pid` † | `kernel` |
| path | `bound` | `pid` † | `bound` with `SO_PEERPIDFD`, else `pid` |
| package | `signed` (MSIX) | `pid` † (bundle id) | `bound` / `pid` (sandbox id, advisory) |
| code | `bound` (Authenticode) | `pid` † (Security framework) | `none` |
| can bind a peer | yes, process handle | **no** | yes with `SO_PEERPIDFD`, else no |
| identify before reading | no | yes | yes |

† Over a plain `AF_UNIX` socket, XNU resolves the audit token from the peer
socket's most recent writer, and `p_starttime` survives `execve`. A helper forked
before the connection that execs another binary after it passes every check.
`bind_attack_darwin_test.go` holds the attack.

**macOS XPC.** Launchd-registered `xpc:service-name` endpoints bind each request
to the exact XPC message before its frame reaches a handler. They supply
`kernel` user and process evidence and a `bound` executable path, satisfying
`listen.Program`. `Package` and `Code` stay unknown, because structural code
validity establishes no trusted publisher. The client APIs require macOS 12 or
newer. `identity.CeilingFor(identity.TransportXPC)` reports this transport;
plain `Ceiling()` describes Unix sockets.

Two processes running as the same user at the same integrity level are not
isolated from each other on Windows or Linux. A prompt such as "allow LogViewer
to read the System log" accurately describes the caller; same-user isolation is
the operating system's to give. [CONTRACT.md](CONTRACT.md) states what a
permission system built on this must refuse to promise.

## Which file a path names

The `fileid` package answers which file a path names, in the caller's view,
and hands back the open file for the effect:

```go
import (
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/fileid"
)

var peer *identity.Peer // from call.Peer() in the example above
var path string         // the path the caller named

h, err := fileid.Open(ctx, peer, path, fileid.Options{}) // peer is the *identity.Peer, or fileid.Self
if err != nil { return err } // a link to a share is refused before the share is contacted
defer h.Close()
key := h.FileID().Key() // volume and file ID; two spellings of one file share it
```

A store keeps `h.FileID().Stored()` and reads it back with `fileid.Revalidate`,
which says `same`, `replaced`, `gone` or `moved`. [CONTRACT.md](CONTRACT.md)'s
`ID-F` rules state the walk and the name comparisons.

## Try it

`cmd/peerid` prints the native stream ceiling, then runs an honest caller and
this platform's impersonation attack against a service using snapshots and
bindings. From this module's root:

```sh
go run ./cmd/peerid
```

It uses a native stream connection. The `bind_attack_*_test.go` files hold the
platform attacks. Darwin's signature checks need cgo and run only on a Mac.
[CONTRACT.md](CONTRACT.md) lists the remaining fixture gaps.

## Where it sits

Below: the platform. Above:
[abstraction-asks](https://github.com/openabstractions/abstraction-asks),
[abstraction-rights](https://github.com/openabstractions/abstraction-rights) and
the other OA services bind every caller through it before reading a request.
One layer of [openabstractions](https://github.com/openabstractions/abstractions).

## Requirements

Go 1.25 or newer and `golang.org/x/sys`. Windows, Linux, macOS.

## Licence

Apache-2.0. See [LICENSE](https://github.com/openabstractions/abstraction-identity/blob/main/LICENSE).

<!-- BEGIN GENERATED PERMISSION DEFINITIONS -->

## Permission definitions

Generated from the existing compiled catalogue. [RIGHTS.json](RIGHTS.json) contains the complete action/profile records, disclosure, lifecycle, first-use behavior, selector support and finite bundles.

This projection has no named action definition for Identity. Receiving peer proof and program comparison retain their existing contract.

<!-- END GENERATED PERMISSION DEFINITIONS -->

## Status

**In development.** Windows named pipes, Linux Unix sockets and macOS XPC provide
the Program evidence used by protected service tests. The macOS Unix socket
path stays below that policy and fails closed.
