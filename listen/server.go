package listen

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

var ErrServerUntrusted = errors.New("listen: connected server is not trusted")

// ServerExpectation comes from trusted caller configuration or installation
// evidence. Never populate it from a server response or a provider identifier.
// Principal matches Kind plus SID (Windows) or UID (POSIX); other User fields
// are descriptive. Program is an absolute image path, with Windows case folding.
// This proves the platform's process/path identity, not code integrity. Process,
// when supplied, additionally pins one server process instance: a PID with a
// nonzero creation time or a nonzero Generation (the pidversion that names an
// instance on macOS), compared by identity.SameProcessInstance [ID-M8]. Over
// XPC only a Generation can pin. Read Process before the client dials, and
// treat this configuration as immutable while clients use it.
//
// RuntimeSigned asks for this account's OpenAbstractions runtime: the image
// the proven server process runs must stand by identity.RuntimeImageAdmits,
// with the publisher SetRuntimePublisher names. It is checked once per
// server process instance. Installed-runtime lookups set it; an expectation
// built from an explicit endpoint leaves it unset.
type ServerExpectation struct {
	Principal     identity.User
	Program       string
	Process       *identity.Process
	RuntimeSigned bool
}

func (e ServerExpectation) validate() error {
	validUser := e.Principal.Kind == "windows" && e.Principal.SID != "" || e.Principal.Kind == "posix" && e.Principal.UID >= 0
	if !validUser || !filepath.IsAbs(e.Program) || strings.IndexByte(e.Program, 0) >= 0 || e.Process != nil && (e.Process.PID <= 0 || e.Process.StartTime.IsZero() && e.Process.Generation == 0) {
		return fmt.Errorf("%w: incomplete principal, absolute program, or process instance", ErrServerUntrusted)
	}
	return nil
}

func (e ServerExpectation) check(b *identity.Binding) error {
	p, err := b.Peer()
	if err != nil {
		return err
	}
	u, err := p.User.AtLeast(identity.ProofBound)
	if err != nil {
		return err
	}
	process, err := p.Process.AtLeast(identity.ProofKernel)
	if err != nil {
		return err
	}
	path, err := p.Path.AtLeast(e.pathProof(process))
	if err != nil {
		return err
	}
	if u.Kind != e.Principal.Kind || u.Kind == "windows" && u.SID != e.Principal.SID || u.Kind == "posix" && u.UID != e.Principal.UID {
		return errors.New("server principal mismatch")
	}
	if !identity.SameSubjectProgram(path, e.Program) {
		return errors.New("server program mismatch")
	}
	if e.Process != nil {
		if err := identity.SameProcessInstance(process, *e.Process); err != nil {
			return fmt.Errorf("server process instance mismatch: %w", err)
		}
	}
	if e.RuntimeSigned {
		return checkRuntimeImage(process, path, runtimePeerOf(p, process))
	}
	return nil
}

// pathProof is the proof the server's program path needs. A peer that is
// this very process, as Process pins it and the kernel proves it, needs its
// path only at ProofPID: on Linux a package update that replaced the file
// while the process runs leaves its path at that proof. Every other server
// needs ProofBound.
func (e ServerExpectation) pathProof(peer identity.Process) identity.Proof {
	if e.Process != nil && e.Process.PID == os.Getpid() && peer.PID == os.Getpid() && identity.SameProcessInstance(peer, *e.Process) == nil {
		return identity.ProofPID
	}
	return identity.ProofBound
}

type serverConn struct {
	net.Conn
	ctx         context.Context
	mu          sync.Mutex
	closed      bool
	closedBy    context.Context
	closedAt    time.Time
	binding     *identity.Binding
	expectation *ServerExpectation
	// capabilities are what the server answered to this connection's session
	// hello (IPC-S6); zero for a connection opened without one.
	capabilities uint32
}

func (c *serverConn) authenticate(e *ServerExpectation, at time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if e == nil {
		return nil
	}
	copy := *e
	if e.Process != nil {
		process := *e.Process
		copy.Process = &process
	}
	c.expectation = &copy
	b, err := identity.BindServerConn(c.Conn, &identity.Options{ConnectedAt: at, SkipCodeSignature: !e.RuntimeSigned || !peerCodeSignsRuntime})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrServerUntrusted, err)
	}
	c.binding = b
	return c.checkLocked()
}

func (c *serverConn) checkLocked() error {
	if c.closed {
		return net.ErrClosed
	}
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if c.binding == nil {
		return nil
	}
	if err := c.expectation.check(c.binding); err != nil {
		return fmt.Errorf("%w: %w", ErrServerUntrusted, err)
	}
	return nil
}

// use binds a pooled connection to one call: its context for checks and
// cancellation, and its deadline. The returned stop detaches the call and
// reports false when cancellation already closed the connection.
func (c *serverConn) use(ctx context.Context) (func() bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.ctx = ctx
	c.mu.Unlock()
	deadline, _ := ctx.Deadline()
	if err := c.Conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	//unchecked: best-effort teardown triggered by context cancellation, no caller left to report a close failure to
	return context.AfterFunc(ctx, func() { c.closeFrom(ctx) }), nil
}

func (c *serverConn) check() error { c.mu.Lock(); defer c.mu.Unlock(); return c.checkLocked() }
func (c *serverConn) Read(p []byte) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	n, err := c.Conn.Read(p)
	if checkErr := c.check(); checkErr != nil {
		return 0, checkErr
	}
	return n, err
}
func (c *serverConn) Write(p []byte) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}
func (c *serverConn) Close() error {
	return c.closeFrom(nil)
}

func (c *serverConn) closeFrom(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.closedBy = ctx
	c.closedAt = time.Now()
	if c.binding != nil {
		c.binding.Close()
	}
	return c.Conn.Close()
}
