package identity

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// BindInheritedUnixServer binds the server end of a dialed AF_UNIX stream
// connection to an endpoint this process created and handed to an engine
// (ID-T8, the inherited-endpoint clause; architect ruling 47 and its
// addendum). The launcher created the listener in a per-launch folder,
// passed that one handle to the engine's contained tree through the
// explicit handle list and closed its own copy; job answers whether a
// process is a member of that tree, as the supervised job's Contains does.
//
// The kernel records the process that bound and listened for the server
// end of a dialed socket (SIO_AF_UNIX_GETPEERPID on Windows, SO_PEERCRED on
// Linux), so on an inherited endpoint it names this process, the endpoint's
// creator. Linux records the most recent caller of listen(2), and macOS's
// LOCAL_PEERTOKEN follows the server socket's most recent writer, so there
// the kernel can name a process of the engine's tree instead. The binding
// therefore admits a server the kernel names as this process or as a member
// of job, read through a pinned process with its creation time, and refuses
// any other with ErrPeerMoved: a listener another process substituted at the
// path, or a stranger of the same account, names itself. A nil job is
// ErrNoBinding, and a connection that is not AF_UNIX is ErrUnsupportedConn.
// Each recheck asks the kernel again and applies the same rule.
//
// The returned Binding keeps the socket's handle and must be closed before
// c. BindUnixServer stays the binding for an endpoint its server binds
// itself.
func BindInheritedUnixServer(c net.Conn, job TreeContains) (*Binding, error) {
	if job == nil {
		return nil, fmt.Errorf("%w: no engine job to check the inherited endpoint's server against", ErrNoBinding)
	}
	if _, ok := c.(*net.UnixConn); !ok {
		return nil, fmt.Errorf("%w: not an AF_UNIX connection", ErrUnsupportedConn)
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil, ErrUnsupportedConn
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, ErrUnsupportedConn
	}
	var (
		inner binder
		peer  *Peer
		ierr  error
	)
	if err := raw.Control(func(fd uintptr) { inner, peer, ierr = bindInheritedServer(Handle(fd), job) }); err != nil {
		return nil, ErrUnsupportedConn
	}
	if ierr != nil {
		return nil, ierr
	}
	return &Binding{peer: peer, boundAt: time.Now(), inner: &bindingState{inner: inner}}, nil
}

// inheritedServerAdmits reports whether process may serve an inherited
// endpoint this process created: this process itself, or a member of the
// engine's job by process id and creation time.
func inheritedServerAdmits(process Process, job TreeContains) error {
	if process.PID <= 0 {
		return fmt.Errorf("%w: the kernel names no process for the inherited endpoint's server", ErrNoBinding)
	}
	if process.PID == os.Getpid() {
		return nil
	}
	in, err := job(process.PID, process.StartTime)
	if err != nil {
		return fmt.Errorf("%w: the engine job's membership of pid %d could not be read: %v", ErrNoBinding, process.PID, err)
	}
	if !in {
		return fmt.Errorf("%w: pid %d serves the inherited endpoint; it is neither this process, which created the endpoint, nor a member of the engine's job",
			ErrPeerMoved, process.PID)
	}
	return nil
}
