package listen

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/peerclose"
)

// ListenRuntimeLeaf serves on the listener the starting runtime handed this
// provider (identity.RuntimeLeafVariable; architect ruling 2026-11-28,
// engines off TCP, point H). Every accepted connection is the starting
// runtime's, bound to it through the kernel's peer id; any other process's
// connection is closed unanswered and reported to refused, which may be nil.
// A provider started without a runtime leaf reads identity.ErrNoRuntimeLeaf
// and serves no designated runtime channel.
func ListenRuntimeLeaf(refused func(error)) (Listener, error) {
	leaf, err := identity.AdoptRuntimeLeaf()
	if err != nil {
		return nil, err
	}
	leaf.Refused = refused
	return &leafListener{leaf: leaf}, nil
}

type leafListener struct{ leaf *identity.RuntimeLeaf }

func (l *leafListener) Accept() (Conn, error) {
	c, b, err := l.leaf.Accept()
	if err != nil {
		return nil, err
	}
	return &leafConn{Conn: peerclose.Watch(c), binding: b}, nil
}

func (l *leafListener) Close() error { return l.leaf.Close() }

func (*leafListener) localParkedListener() {}

type leafConn struct {
	net.Conn
	binding *identity.Binding
}

func (c *leafConn) Bind() (*identity.Binding, error) { return c.binding, nil }

func (c *leafConn) Close() error {
	//unchecked: the binding holds no handle of its own; the connection's close is the one reported
	c.binding.Close()
	return c.Conn.Close()
}

// routes holds the dialers Route installed, by endpoint.
var routes struct {
	mu    sync.RWMutex
	byEnd map[string]*route
}

type route struct {
	// program is the routed provider's program; a call whose Server
	// expectation names another program keeps the platform dialer. Empty
	// routes every call (a test's leaf).
	program string
	dial    func(context.Context) (net.Conn, error)
}

// Route sends every FrameClient call to endpoint that expects program as
// its server, or expects no server, through dial, in place of the platform
// dialer: the runtime reaches a provider it started on the runtime leaf it
// handed it. dial authenticates its server itself (the inherited endpoint's
// binding), so a routed call carries no local Server expectation and keeps
// no session. A call expecting another program's server keeps the platform
// dialer and its expectation: a declared endpoint name can also name a
// service the runtime serves itself. An empty program routes nothing. The
// returned function removes this route, and only this one.
func Route(endpoint, program string, dial func(context.Context) (net.Conn, error)) (unroute func()) {
	if program == "" {
		return func() {}
	}
	return addRoute(endpoint, program, dial)
}

func addRoute(endpoint, program string, dial func(context.Context) (net.Conn, error)) (unroute func()) {
	r := &route{program: program, dial: dial}
	routes.mu.Lock()
	if routes.byEnd == nil {
		routes.byEnd = map[string]*route{}
	}
	routes.byEnd[endpoint] = r
	routes.mu.Unlock()
	return func() {
		routes.mu.Lock()
		if routes.byEnd[endpoint] == r {
			delete(routes.byEnd, endpoint)
		}
		routes.mu.Unlock()
	}
}

// Routed reports whether calls to endpoint go through a Route.
func Routed(endpoint string) bool {
	routes.mu.RLock()
	defer routes.mu.RUnlock()
	return routes.byEnd[endpoint] != nil
}

// withRoute is c as a call makes it: an endpoint with a Route dials through
// it unless c expects another program's server. A client with its own
// Dialer keeps it.
func (c FrameClient) withRoute() FrameClient {
	if c.Dialer != nil || c.Endpoint == "" {
		return c
	}
	routes.mu.RLock()
	r := routes.byEnd[c.Endpoint]
	routes.mu.RUnlock()
	if r == nil || c.Server != nil && r.program != "" && !identity.SameSubjectProgram(c.Server.Program, r.program) {
		return c
	}
	c.Dialer = func(ctx context.Context, _ string) (net.Conn, error) { return r.dial(ctx) }
	c.Server, c.Sessions = nil, false
	return c
}

// UseTestRuntimeLeaf gives this test process a runtime leaf it admits
// itself on, and routes endpoint to it, for a test that serves a designated
// runtime channel in one process and calls it at endpoint. The next
// ListenRuntimeLeaf takes the leaf. The returned function removes the route
// and the leaf's folder. It refuses outside a test binary.
func UseTestRuntimeLeaf(endpoint string) (cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "oaleaf")
	if err != nil {
		return nil, err
	}
	socket := filepath.Join(dir, "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	if err := identity.UseTestRuntimeLeaf(l); err != nil {
		return nil, errors.Join(err, l.Close(), os.RemoveAll(dir))
	}
	unroute := addRoute(endpoint, "", func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	})
	return func() {
		unroute()
		//unchecked: a test's temporary folder
		os.RemoveAll(dir)
	}, nil
}
