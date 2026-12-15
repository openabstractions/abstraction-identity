package listen

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"golang.org/x/sys/windows"
)

// channelPipe carries reads and writes on one pipe handle at the same time;
// every Windows pipe end listen returns is one. Go's os.File keeps one file offset for both directions of a
// pipe, which a concurrent read and write race on. Reads stay with os.File
// and Go's poller, which waits in the kernel and costs no CPU while the
// channel is idle. Writes own their OVERLAPPED and event: a write the pipe
// buffer takes completes at once, and a larger one waits on its event. The
// event's low bit keeps those completions off Go's I/O completion port,
// which the handle stays joined to.
type channelPipe struct {
	conn interface {
		io.ReadCloser
		SetReadDeadline(time.Time) error
	}
	bind   func() (*identity.Binding, error)
	sys    syscall.Conn
	h      windows.Handle
	w      pipeDirection
	mu     sync.Mutex
	closed bool
}

type pipeDirection struct {
	mu       sync.Mutex
	ov       windows.Overlapped
	done     windows.Handle
	wake     windows.Handle
	dmu      sync.Mutex
	deadline time.Time
	pin      runtime.Pinner
}

// channelIO gives a receiver's channel connection a channelPipe when it is a
// Windows pipe, and returns a channelPipe or any other connection unchanged.
func channelIO(c deadlineConn) deadlineConn {
	if p, ok := c.(*channelPipe); ok {
		return p
	}
	if p := newChannelPipe(c); p != nil {
		p.bind = c.Bind
		return p
	}
	return c
}

// channelNetIO is channelIO for the client's end.
func channelNetIO(c net.Conn) net.Conn {
	if p := newChannelPipe(c); p != nil {
		return p
	}
	return c
}

func newChannelPipe(c io.Closer) *channelPipe {
	if p, ok := c.(*channelPipe); ok {
		return p
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	reader, ok := c.(interface {
		io.ReadCloser
		SetReadDeadline(time.Time) error
	})
	if !ok {
		return nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil
	}
	var h windows.Handle
	if err := raw.Control(func(fd uintptr) { h = windows.Handle(fd) }); err != nil {
		return nil
	}
	p := &channelPipe{conn: reader, sys: sc, h: h}
	if p.w.done, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return nil
	}
	if p.w.wake, err = windows.CreateEvent(nil, 0, 0, nil); err != nil {
		p.closeEvents()
		return nil
	}
	return p
}

func (p *channelPipe) closeEvents() {
	for _, d := range []*pipeDirection{&p.w} {
		d.dmu.Lock()
		for _, e := range []*windows.Handle{&d.done, &d.wake} {
			if *e != 0 {
				//unchecked: releasing an event no operation waits on
				windows.CloseHandle(*e)
				*e = 0
			}
		}
		d.dmu.Unlock()
	}
}

func (p *channelPipe) Bind() (*identity.Binding, error) {
	if p.bind == nil {
		return nil, identity.ErrNoBinding
	}
	return p.bind()
}

// SyscallConn is the pipe file's own, for reading the handle.
func (p *channelPipe) SyscallConn() (syscall.RawConn, error) { return p.sys.SyscallConn() }

func (p *channelPipe) LocalAddr() net.Addr  { return pipeAddr("pipe") }
func (p *channelPipe) RemoteAddr() net.Addr { return pipeAddr("pipe") }

func (p *channelPipe) Read(b []byte) (int, error) { return p.conn.Read(b) }

func (p *channelPipe) Write(b []byte) (int, error) {
	written := 0
	for written < len(b) {
		n, err := p.w.do(p.h, b[written:], true)
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (p *channelPipe) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *channelPipe) SetWriteDeadline(t time.Time) error { return p.w.setDeadline(t) }
func (p *channelPipe) SetDeadline(t time.Time) error {
	return errors.Join(p.conn.SetReadDeadline(t), p.w.setDeadline(t))
}

// Close closes the pipe, which ends both directions' pending operations,
// and releases the events once they have returned.
func (p *channelPipe) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	err := p.conn.Close()
	p.w.mu.Lock()
	p.closeEvents()
	p.w.mu.Unlock()
	return err
}

func (d *pipeDirection) setDeadline(t time.Time) error {
	d.dmu.Lock()
	d.deadline = t
	wake := d.wake
	d.dmu.Unlock()
	if wake == 0 {
		return net.ErrClosed
	}
	return windows.SetEvent(wake)
}

// do runs one write, and once a read, and waits for it in the kernel until it
// completes or the direction's deadline passes.
func (d *pipeDirection) do(h windows.Handle, b []byte, write bool) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dmu.Lock()
	deadline, closed := d.deadline, d.done == 0
	d.dmu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	d.ov = windows.Overlapped{HEvent: d.done | 1}
	if len(b) > 0 {
		d.pin.Pin(&b[0])
	}
	d.pin.Pin(&d.ov)
	defer d.pin.Unpin()
	var n uint32
	var err error
	if write {
		err = windows.WriteFile(h, b, &n, &d.ov)
	} else {
		err = windows.ReadFile(h, b, &n, &d.ov)
	}
	if err == nil {
		return int(n), nil
	}
	if err != windows.ERROR_IO_PENDING {
		return int(n), err
	}
	for {
		wait := uint32(windows.INFINITE)
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				return d.cancel(h)
			}
			wait = uint32(min((left+time.Millisecond-1)/time.Millisecond, windows.INFINITE-1))
		}
		event, err := windows.WaitForMultipleObjects([]windows.Handle{d.done, d.wake}, false, wait)
		switch {
		case err != nil:
			return d.cancel(h)
		case event == windows.WAIT_OBJECT_0:
			if err := windows.GetOverlappedResult(h, &d.ov, &n, false); err != nil {
				if err == windows.ERROR_IO_INCOMPLETE {
					continue
				}
				return int(n), err
			}
			return int(n), nil
		case event == windows.WAIT_OBJECT_0+1:
			d.dmu.Lock()
			deadline = d.deadline
			d.dmu.Unlock()
		case event == uint32(windows.WAIT_TIMEOUT):
			return d.cancel(h)
		default:
			return d.cancel(h)
		}
	}
}

// cancel ends a pending operation at its deadline. Bytes it moved before the
// cancel took effect are reported with no error.
func (d *pipeDirection) cancel(h windows.Handle) (int, error) {
	var n uint32
	//unchecked: the operation may have completed already; its result is read below either way
	windows.CancelIoEx(h, &d.ov)
	err := windows.GetOverlappedResult(h, &d.ov, &n, true)
	if n > 0 {
		return int(n), nil
	}
	if err == nil || err == windows.ERROR_OPERATION_ABORTED {
		return 0, os.ErrDeadlineExceeded
	}
	return 0, err
}
