package listen

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// scriptedAcceptListener returns its scripted errors, then its connections,
// then waits for Close and reports net.ErrClosed.
type scriptedAcceptListener struct {
	mu     sync.Mutex
	errs   []error
	conns  []Conn
	closed chan struct{}
	once   sync.Once
	calls  int
}

func newScriptedAcceptListener(errs []error, conns ...Conn) *scriptedAcceptListener {
	return &scriptedAcceptListener{errs: errs, conns: conns, closed: make(chan struct{})}
}

func (l *scriptedAcceptListener) Accept() (Conn, error) {
	l.mu.Lock()
	l.calls++
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		return nil, err
	}
	if len(l.conns) > 0 {
		c := l.conns[0]
		l.conns = l.conns[1:]
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *scriptedAcceptListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// plainAcceptConn hides the deadlines, so the listener delivers it unchanged.
type plainAcceptConn struct{ c net.Conn }

func (p plainAcceptConn) Read(b []byte) (int, error)  { return p.c.Read(b) }
func (p plainAcceptConn) Write(b []byte) (int, error) { return p.c.Write(b) }
func (p plainAcceptConn) Close() error                { return p.c.Close() }

func (plainAcceptConn) Bind() (*identity.Binding, error) { return nil, nil }

// The scripted listener emits three transient errors before retry succeeds.
// Bound its test and the Close setup by multiples of the backoff ceiling.
const (
	acceptRetryFixtureBudget = 5 * acceptBackoffMax
	acceptBackoffSetupBudget = 3 * acceptBackoffMax
)

func TestSessionAcceptRetriesTransientErrors(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	inner := newScriptedAcceptListener([]error{
		syscall.Errno(0xE8), // ERROR_NO_DATA
		errors.New("accept: too many open files"),
		syscall.ECONNABORTED,
	}, plainAcceptConn{a})
	l := Sessions(inner, SessionOptions{})
	defer l.Close()
	got := make(chan Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			t.Error(err)
		}
		got <- c
	}()
	select {
	case c := <-got:
		if c == nil {
			t.Fatal("no connection")
		}
		c.Close()
	case <-time.After(acceptRetryFixtureBudget):
		t.Fatal("listener stopped serving after transient Accept errors")
	}
}

func TestSessionCloseDuringAcceptBackoffIsPrompt(t *testing.T) {
	errs := make([]error, 20)
	for i := range errs {
		errs[i] = errors.New("transient")
	}
	inner := newScriptedAcceptListener(errs)
	l := Sessions(inner, SessionOptions{})
	// Let the backoff grow toward its one-second ceiling.
	deadline := time.Now().Add(acceptBackoffSetupBudget)
	for {
		inner.mu.Lock()
		n := inner.calls
		inner.mu.Unlock()
		if n >= 9 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	l.Close()
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("Close took %v during an accept backoff", d)
	}
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
}

func TestSessionClosedInnerListenerEndsAcceptLoop(t *testing.T) {
	inner := newScriptedAcceptListener([]error{errors.New("transient"), net.ErrClosed})
	l := Sessions(inner, SessionOptions{}).(*sessionListener)
	select {
	case <-l.acceptDone:
	case <-time.After(acceptRetryFixtureBudget):
		t.Fatal("accept loop kept running after its inner listener closed")
	}
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept = %v, want net.ErrClosed", err)
	}
	l.Close()
}

func TestAcceptBackoffDoublesToOneSecond(t *testing.T) {
	d := time.Duration(0)
	for i := 0; i < 20; i++ {
		d = acceptBackoff(d)
	}
	if d != acceptBackoffMax {
		t.Fatalf("backoff = %v, want %v", d, acceptBackoffMax)
	}
}
