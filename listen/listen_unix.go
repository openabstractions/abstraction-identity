//go:build !windows

package listen

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/privatedir"
	"golang.org/x/sys/unix"
)

// unixConn is an accepted connection whose binding may still be completing.
// done is closed once binding and err are final; closed is closed by Close.
// caller is final before Accept returns the connection.
type unixConn struct {
	net.Conn
	caller    RequestCaller
	named     bool
	done      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	binding   *identity.Binding
	err       error
	shut      bool
}

func newUnixConn(c net.Conn) *unixConn {
	return &unixConn{Conn: c, done: make(chan struct{}), closed: make(chan struct{})}
}

// name records the caller the binding taken at accept names.
func (c *unixConn) name(b *identity.Binding, err error) {
	if err == nil && b != nil {
		c.caller, c.named = CallerOf(b.Captured()), true
	}
}

// settle records the binding's outcome. A connection already closed releases
// the binding at once.
func (c *unixConn) settle(b *identity.Binding, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shut {
		if b != nil {
			b.Close()
		}
		b, err = nil, net.ErrClosed
	}
	c.binding, c.err = b, err
	close(c.done)
}

// Bind waits for the connection's binding, or for the connection to close.
func (c *unixConn) Bind() (*identity.Binding, error) {
	select {
	case <-c.done:
	case <-c.closed:
		select {
		case <-c.done:
		default:
			return nil, net.ErrClosed
		}
	}
	return c.binding, c.err
}

func (c *unixConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.mu.Lock()
		c.shut = true
		if c.binding != nil {
			c.binding.Close()
		}
		c.mu.Unlock()
	})
	return c.Conn.Close()
}

type unixListener struct {
	net.Listener
	lock *os.File
}

// ListenAdmitting is Listen for a pipe that also admits AppContainers
// (ID-K1). No platform but Windows has them, so naming one is refused.
func ListenAdmitting(path string, containers ...string) (Listener, error) {
	if len(containers) > 0 {
		return nil, errors.New("listen: AppContainers exist only on Windows")
	}
	return Listen(path)
}

// The endpoint belongs to whoever holds the lock beside it, never to whoever
// unlinked last. Removing the socket before binding, which is what this did,
// lets a second start detach a healthy first listener from its address, and a
// probe before the unlink only narrows that window - the answer is stale by
// the time it is acted on. The lock is taken first and held for the listener's
// life, so a socket at the path is stale exactly when nobody holds the lock,
// only the holder ever removes one, and two starts race on the lock rather
// than on the address.
func Listen(path string) (Listener, error) {
	if listener, handled, err := listenMessageEndpoint(path); handled {
		return listener, err
	}
	if os.Getuid() != os.Geteuid() {
		return nil, fmt.Errorf("listen: mixed real/effective user identity")
	}
	if err := privatedir.Ensure(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), path+".lock")
	info, err := lock.Stat()
	if err != nil {
		lock.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 {
		lock.Close()
		return nil, fmt.Errorf("listen: lock is not an owned ordinary private file")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: another listener holds %s", ErrTaken, path)
		}
		return nil, err
	}
	if err := clearStale(path); err != nil {
		lock.Close()
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		lock.Close()
		return nil, fmt.Errorf("listen: %s was bound but could not be shut to other accounts: %w", path, err)
	}
	return &unixListener{Listener: l, lock: lock}, nil
}

// Only the lock's holder reaches here, so a socket at the path answers to
// nobody and goes. Anything that is not a socket is somebody else's file,
// whatever this path was meant to be, and is refused rather than deleted.
func clearStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: socket owner differs from this account", ErrTaken)
	}
	if fi.Mode().Type()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: %s is not a socket, and a listener does not remove it", ErrTaken, path)
	}
	return os.Remove(path)
}

// Accept pins the peer on the line after accept. Where the program's code
// check is separate (codeCheckDeferred), it runs for this connection alone,
// and Bind waits for it; the pin taken here must still name the same image
// afterwards.
func (l *unixListener) Accept() (Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	at := time.Now()
	uc := newUnixConn(c)
	if !codeCheckDeferred {
		b, err := identity.BindConn(c, &identity.Options{ConnectedAt: at})
		uc.name(b, err)
		uc.settle(b, err)
		return uc, nil
	}
	pin, err := identity.BindConn(c, &identity.Options{ConnectedAt: at, SkipCodeSignature: true})
	if err != nil {
		uc.settle(nil, err)
		return uc, nil
	}
	uc.name(pin, nil)
	go func() { uc.settle(checkCode(c, pin, at)) }()
	return uc, nil
}

// checkCode binds c again with its code check and keeps that binding only
// when pin, the binding taken at accept, still holds and names the same
// process and image. pin is released either way.
func checkCode(c net.Conn, pin *identity.Binding, at time.Time) (*identity.Binding, error) {
	defer pin.Close()
	b, err := identity.BindConn(c, &identity.Options{ConnectedAt: at})
	if err != nil {
		return nil, err
	}
	first, err := pin.Peer()
	if err != nil {
		b.Close()
		return nil, err
	}
	now := b.Captured()
	firstPath, _ := first.Path.Get()
	nowPath, _ := now.Path.Get()
	firstProc, _ := first.Process.Get()
	nowProc, _ := now.Process.Get()
	if firstPath != nowPath || firstProc.PID != nowProc.PID {
		b.Close()
		return nil, fmt.Errorf("%w: the peer named another program when its code was checked", identity.ErrPeerMoved)
	}
	return b, nil
}

// The socket is unlinked by the listener it belongs to, and the lock is let go
// only after that, so nothing sees an address with no listener behind it. The
// lock file itself stays: removing it is what would put two starters back on
// one race.
func (l *unixListener) Close() error {
	err := l.Listener.Close()
	l.lock.Close()
	return err
}

func Dial(path string) (net.Conn, error) { return net.Dial("unix", path) }

func Endpoint(service string) string {
	// Providers launched by the runtime receive the resolved socket address.
	// Preserve it when an older provider entrypoint calls Endpoint again.
	if filepath.IsAbs(service) {
		return service
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return d + "/openabstractions-" + service + ".sock"
	}
	return os.TempDir() + "/openabstractions-" + service + "-" + os.Getenv("USER") + ".sock"
}

func (*unixListener) localParkedListener() {}
