package identity

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

// Errors a binding returns instead of an identity.
var (
	// ErrNoBinding means this machine has no primitive that ties an
	// identity to the process that opened the connection. It is not a
	// weaker answer; it is the absence of one, and a service that needs a
	// peer bound must refuse the connection. Ceiling().Binding says what is
	// missing.
	ErrNoBinding = errors.New("identity: this machine cannot bind a peer to a connection")

	// ErrPeerGone means there was no live process to bind to. It comes from
	// [Bind] or [Binding.RetainProcess], from rechecking an exited Linux
	// AF_UNIX peer, and from a Windows loopback recheck of a half-closed
	// connection whose creator has exited. [WatchProcessInstanceEnd] answers
	// it for a process instance that has ended. Explicitly retained process pins
	// keep their historical capture after the process exits.
	ErrPeerGone = errors.New("identity: there is no live peer to bind to")

	// ErrPeerPending means an initial Linux loopback lookup found the
	// kernel socket row but no descriptor holder before any process was
	// observed or pinned. A dial can
	// finish before the server accepts. No identity has been captured; a
	// caller may wait within its existing context before trying this same
	// connection again. It also matches ErrPeerGone. Other missing-peer,
	// process-exit and binding-recheck failures do not match ErrPeerPending.
	ErrPeerPending = fmt.Errorf("%w: no descriptor holder was observed for the connected socket", ErrPeerGone)

	// ErrPeerMoved means the connection no longer answers for the process
	// that was captured when it was accepted.
	ErrPeerMoved = errors.New("identity: the connection has moved to a different program since it was accepted")
)

// A Binding is a peer identity captured when the connection was accepted,
// together with whatever handle the platform offers for asking, later, whether
// that capture is still true.
//
// It exists because [OfHandle] answers by looking the peer up at the moment it
// is called, and a lookup is a race by construction: every platform here
// resolves a program from a number, and the thing that number refers to can
// change. A Binding takes the answer once, at the only instant the caller
// controls, and refuses afterwards rather than re-deriving.
//
// When to call it differs by platform, and the difference is not cosmetic:
//
//   - Linux and macOS: at accept, before the service reads a single byte. On
//     macOS this is load-bearing. LOCAL_PEERTOKEN follows the socket's most
//     recent writer, so a byte written by another process before this call is
//     a byte this call believes.
//   - Windows: after the first read, the same precondition [OfHandle] has.
//     Nothing is lost by waiting: the client process id is written onto the
//     pipe instance by the kernel when the client opens it and never moves,
//     and a Windows process cannot replace its own image.
type Binding struct {
	peer    *Peer
	boundAt time.Time
	inner   binder
}

type binder interface {
	recheck() error
	alive() (bool, error)
	release() error
}

type processRetainer interface {
	retainProcess() (binder, error)
}

func (b *bindingState) retainProcess() (binder, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return nil, net.ErrClosed
	}
	r, ok := b.inner.(processRetainer)
	if !ok {
		return nil, ErrNoBinding
	}
	if err := b.inner.recheck(); err != nil {
		return nil, err
	}
	live, err := b.inner.alive()
	if err != nil {
		return nil, err
	}
	if !live {
		return nil, ErrPeerGone
	}
	pin, err := r.retainProcess()
	if err != nil {
		return nil, err
	}
	// Check the duplicate too: exit or an image contradiction during acquisition
	// must not produce a new live lease.
	if err = pin.recheck(); err == nil {
		live, err = pin.alive()
		if err == nil && !live {
			err = ErrPeerGone
		}
	}
	if err != nil {
		pin.release()
		return nil, err
	}
	return pin, nil
}

// bindingState owns the platform handle. Every Binding view reaches the same
// state, so an owner closing the handle cannot race a shared request that is
// rechecking or querying it.
type bindingState struct {
	mu       sync.RWMutex
	inner    binder
	retained *retainedLiveness
	closed   bool
	closeErr error
}

func (b *bindingState) recheck() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return net.ErrClosed
	}
	return b.inner.recheck()
}

func (b *bindingState) alive() (bool, error) {
	if b.retained != nil {
		return b.retained.alive()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return false, net.ErrClosed
	}
	return b.inner.alive()
}

func (b *bindingState) release() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return b.closeErr
	}
	if b.retained != nil {
		b.retained.retire()
	}
	b.closeErr = b.inner.release()
	b.closed = true
	return b.closeErr
}

// Bind captures the peer identity of an accepted local connection and keeps
// the platform handle needed to re-check it.
//
// The returned Binding must be closed. See the type documentation for when to
// call this, which is not the same on all three platforms.
func Bind(h Handle, opts *Options) (*Binding, error) {
	inner, peer, err := bindHandle(h, opts)
	if err != nil {
		return nil, err
	}
	return &Binding{peer: peer, boundAt: time.Now(), inner: &bindingState{inner: inner}}, nil
}

// BindConn is [Bind] for a net.Conn that is willing to give up its handle.
//
// The returned Binding keeps a reference to that handle and is only valid
// while c is open: close the Binding before closing c. This is the one place
// this package holds a descriptor outside raw.Control, and it is unavoidable -
// a binding that has to be re-checked later cannot re-derive the handle it was
// taken from.
func BindConn(c net.Conn, opts *Options) (*Binding, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil, ErrUnsupportedConn
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, ErrUnsupportedConn
	}
	var (
		b    *Binding
		ierr error
	)
	if err := raw.Control(func(fd uintptr) { b, ierr = Bind(Handle(fd), opts) }); err != nil {
		return nil, ErrUnsupportedConn
	}
	return b, ierr
}

// Peer returns the captured identity, having first confirmed that nothing has
// contradicted it. It returns [ErrPeerMoved] instead of a stale answer.
//
// Connection bindings for Linux AF_UNIX answer [ErrPeerGone] after exit.
// A Windows loopback connection that is still half-closed after its creator
// exited also answers [ErrPeerGone] because the owner table cannot name who
// holds it. Other bindings can describe historical facts; see [Binding.Alive].
// A retained Darwin XPC pin also keeps the historical capture after exec ends
// that code occurrence; its Alive result is false for both exit and exec.
func (b *Binding) Peer() (*Peer, error) {
	if err := b.inner.recheck(); err != nil {
		return nil, err
	}
	return b.peer, nil
}

// Alive reports whether the bound process still exists. It is a separate
// question from whether the identity is still trustworthy, and services that
// conflate the two end up refusing honest callers that happened to exit.
// Independently retained Windows, Linux pidfd, and Darwin XPC message pins
// query liveness without waiting for the binding lock. A Darwin XPC message
// pin's captured code occurrence ends on exec as well as exit. Active lease
// consumers require this result.
func (b *Binding) Alive() (bool, error) { return b.inner.alive() }

// Captured returns the identity as it was at bind time without re-checking it.
// It is for log lines and for tests that need to compare the two answers. A
// permission decision uses [Binding.Peer].
func (b *Binding) Captured() *Peer { return b.peer }

// BoundAt is when the capture was taken.
func (b *Binding) BoundAt() time.Time { return b.boundAt }

// EvidenceValidUntil is the expiry of captured time-sensitive evidence.
// It is zero when this binding captured no evidence with a recorded expiry.
// On Windows it preserves the original Authenticode verdict deadline even
// when Bind reused a verdict verified for an earlier connection.
func (b *Binding) EvidenceValidUntil() time.Time { return b.peer.evidenceValidUntil }

// Check is [Peer.Check] against the re-checked capture.
func (b *Binding) Check(n Need) error {
	p, err := b.Peer()
	if err != nil {
		return err
	}
	return p.Check(n)
}

// Close releases the platform handle. A Binding that is not closed leaks a
// pidfd on Linux and a process handle on Windows for as long as the service
// runs.
func (b *Binding) Close() error { return b.inner.release() }

// Shared returns a view of b for one request on a connection that carries
// several. The view rechecks through b's platform handle exactly as b does,
// and closing it releases nothing: the connection's owner closes b, after
// every view is done.
func (b *Binding) Shared() *Binding {
	return &Binding{peer: b.peer, boundAt: b.boundAt, inner: sharedBinder{b.inner}}
}

// RetainProcess returns an independently owned pin to this capture's process.
// Acquire it while the original connection and Binding are still open. It
// rechecks the capture and requires a live process; it never opens a process
// by a remembered PID or retains the connection descriptor. Close the result.
// Closing the original Binding or connection leaves this pin usable.
//
// Peer retains the usual historical-capture semantics after process exit;
// a lease consumer must require Alive as well as Peer/Check and respect the
// original EvidenceValidUntil. BoundAt and evidence deadlines are preserved.
// Windows duplicates the process handle; Linux duplicates the pidfd and keeps
// the existing exec guard. Darwin XPC retains the exact message's dynamic code
// occurrence: Alive becomes false after exit or exec, while Peer remains the
// original historical capture. The pin cannot authenticate a later message;
// that message requires its own binding. Darwin Unix sockets return ErrNoBinding
// because their borrowed descriptor cannot supply this independent lifetime.
func (b *Binding) RetainProcess() (*Binding, error) {
	if b == nil || b.inner == nil {
		return nil, ErrNoBinding
	}
	r, ok := b.inner.(processRetainer)
	if !ok {
		return nil, ErrNoBinding
	}
	pin, err := r.retainProcess()
	if err != nil {
		return nil, err
	}
	return &Binding{peer: b.peer, boundAt: b.boundAt, inner: &bindingState{inner: pin, retained: newRetainedLiveness(pin)}}, nil
}

type sharedBinder struct{ binder }

func (sharedBinder) release() error { return nil }

func (b sharedBinder) retainProcess() (binder, error) {
	if r, ok := b.binder.(processRetainer); ok {
		return r.retainProcess()
	}
	return nil, ErrNoBinding
}
