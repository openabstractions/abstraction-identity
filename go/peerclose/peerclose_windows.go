// Package peerclose makes reads on a Windows AF_UNIX connection see the
// peer's close.
package peerclose

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows AF_UNIX (afunix.sys) can lose a peer's close: a receive that is
// pending or being posted as the close arrives is never completed, so Go's
// overlapped read, and a blocking recv alike, wait until their deadline.
// The socket's own state still records the close: WSAPoll's POLLHUP and
// WSAEventSelect's FD_CLOSE report every one. peerCloseConn waits on that
// state before each read and reads only when bytes are waiting, so a close
// is always seen. The wait blocks on two events, the socket's and one set
// by Close and by deadline changes; it never polls.

var (
	ws2                  = windows.NewLazySystemDLL("ws2_32.dll")
	wsaEventSelect       = ws2.NewProc("WSAEventSelect")
	wsaEnumNetworkEvents = ws2.NewProc("WSAEnumNetworkEvents")
)

const (
	fdRead     = 1 << 0
	fdClose    = 1 << 5
	fdCloseBit = 5
	fionbio    = 0x8004667e
	fionread   = 0x4004667f
)

// wsaNetworkEvents is WSANETWORKEVENTS.
type wsaNetworkEvents struct {
	events int32
	codes  [10]int32
}

// peerCloseConn is a Windows AF_UNIX connection whose reads see the peer's close.
type peerCloseConn struct {
	net.Conn
	raw syscall.RawConn
	// socket is signalled by the socket's FD_READ and FD_CLOSE; wake by Close
	// and by deadline changes.
	socket, wake windows.Handle
	reading      sync.Mutex // one reader owns socket and wake at a time
	mu           sync.Mutex
	deadline     time.Time
	closed       bool
	ended        error // the peer's close once seen: io.EOF or its reset
}

// Watch returns c with reads that see the peer's close when c is a Windows
// AF_UNIX socket, and c itself for any other type or when the events cannot
// be made.
func Watch(c net.Conn) net.Conn {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return c
	}
	if a := c.LocalAddr(); a == nil || a.Network() != "unix" {
		return c
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return c
	}
	socket, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return c
	}
	wake, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(socket)
		return c
	}
	return &peerCloseConn{Conn: c, raw: raw, socket: socket, wake: wake}
}

// SyscallConn returns the socket's own RawConn, so identity binding works
// before or after the watch.
func (c *peerCloseConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

func (c *peerCloseConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Read(p)
	}
	c.reading.Lock()
	defer c.reading.Unlock()
	for {
		c.mu.Lock()
		closed, deadline, ended := c.closed, c.deadline, c.ended
		if !closed {
			windows.ResetEvent(c.wake)
		}
		c.mu.Unlock()
		if closed {
			// The connection reports its own closed state.
			return c.Conn.Read(p)
		}
		wait := uint32(windows.INFINITE)
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				// The connection reports its own deadline.
				return c.Conn.Read(p)
			}
			wait = uint32(min((left+time.Millisecond-1)/time.Millisecond, windows.INFINITE-1))
		}
		var readable bool
		var err error
		if ended != nil {
			readable, err = c.waiting()
		} else {
			readable, err = c.await(wait)
		}
		if err != nil {
			return 0, &net.OpError{Op: "read", Net: "unix", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
		}
		if readable {
			return c.Conn.Read(p)
		}
		c.mu.Lock()
		ended = c.ended
		c.mu.Unlock()
		if ended != nil {
			if ended == io.EOF {
				return 0, io.EOF
			}
			return 0, &net.OpError{Op: "read", Net: "unix", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: ended}
		}
		// Woken by Close or a new deadline, or the deadline passed: look again.
	}
}

// await waits up to wait milliseconds for bytes, the peer's close, or wake.
// It reports whether bytes are waiting; a close it saw is in c.ended.
func (c *peerCloseConn) await(wait uint32) (readable bool, err error) {
	control := c.raw.Control(func(fd uintptr) {
		s := windows.Handle(fd)
		if r, _, e := wsaEventSelect.Call(fd, uintptr(c.socket), fdRead|fdClose); int32(r) != 0 {
			err = os.NewSyscallError("WSAEventSelect", e)
			return
		}
		_, waitErr := windows.WaitForMultipleObjects([]windows.Handle{c.socket, c.wake}, false, wait)
		var events wsaNetworkEvents
		r, _, e := wsaEnumNetworkEvents.Call(fd, uintptr(c.socket), uintptr(unsafe.Pointer(&events)))
		// Dissociate the event and give the socket back its blocking mode,
		// which WSAEventSelect cleared; Go's overlapped I/O uses either.
		wsaEventSelect.Call(fd, 0, 0)
		var blocking uint32
		var returned uint32
		//unchecked: overlapped reads and writes behave the same in either mode
		windows.WSAIoctl(s, fionbio, (*byte)(unsafe.Pointer(&blocking)), 4, nil, 0, &returned, nil, 0)
		switch {
		case waitErr != nil:
			err = os.NewSyscallError("WaitForMultipleObjects", waitErr)
		case int32(r) != 0:
			err = os.NewSyscallError("WSAEnumNetworkEvents", e)
		case events.events&fdClose != 0:
			c.mu.Lock()
			if code := events.codes[fdCloseBit]; code != 0 {
				c.ended = os.NewSyscallError("wsarecv", syscall.Errno(code))
			} else {
				c.ended = io.EOF
			}
			c.mu.Unlock()
			readable, err = pending(s)
		case events.events&fdRead != 0:
			readable = true
		}
	})
	if control != nil {
		return false, control
	}
	return readable, err
}

// waiting reports whether bytes remain after the peer's close was seen.
func (c *peerCloseConn) waiting() (readable bool, err error) {
	control := c.raw.Control(func(fd uintptr) { readable, err = pending(windows.Handle(fd)) })
	if control != nil {
		return false, control
	}
	return readable, err
}

func pending(s windows.Handle) (bool, error) {
	var n, returned uint32
	if err := windows.WSAIoctl(s, fionread, nil, 0, (*byte)(unsafe.Pointer(&n)), 4, &returned, nil, 0); err != nil {
		return false, os.NewSyscallError("WSAIoctl", err)
	}
	return n > 0, nil
}

func (c *peerCloseConn) SetDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *peerCloseConn) SetReadDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return c.Conn.SetReadDeadline(t)
}

func (c *peerCloseConn) setReadDeadline(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	if !c.closed {
		windows.SetEvent(c.wake)
	}
}

// Close wakes a waiting reader first: the socket closes only once that
// reader leaves the socket's Control.
func (c *peerCloseConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return c.Conn.Close()
	}
	c.closed = true
	windows.SetEvent(c.wake)
	c.mu.Unlock()
	err := c.Conn.Close()
	c.reading.Lock()
	windows.CloseHandle(c.socket)
	windows.CloseHandle(c.wake)
	c.reading.Unlock()
	return err
}
