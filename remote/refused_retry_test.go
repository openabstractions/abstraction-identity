package remote

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/listen"
)

// listenerComesLater is how long after the call the peer's listener opens.
const listenerComesLater = 3 * time.Second

// freeAddress is a loopback address that no listener holds.
func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	return address
}

// testCall is a call context that ends at the test's own deadline.
func testCall(t *testing.T) (context.Context, context.CancelFunc) {
	if deadline, ok := t.Deadline(); ok {
		return context.WithDeadline(t.Context(), deadline)
	}
	return context.WithCancel(t.Context())
}

// A call whose connection the listener refused connects once the listener
// comes, within the caller's time, and the request runs once.
func TestRefusedDialConnectsWhenTheListenerComes(t *testing.T) {
	server, client := credentials(t)
	address := freeAddress(t)
	if conn, err := net.Dial("tcp", address); err == nil || !connectionRefused(err) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("the address answers before its listener: %v", err)
	}
	c, err := (Dialer{TLS: client, Admit: remoteTestPin(t, server), RetryRefused: true}).Client(address)
	if err != nil {
		t.Fatal(err)
	}
	var ran atomic.Int32
	opened := make(chan struct{})
	time.AfterFunc(listenerComesLater, func() {
		defer close(opened)
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Errorf("the listener cannot come back at %s: %v", address, err)
			return
		}
		s := Server{TLS: server, Admit: remoteTestPin(t, client), Timeout: 30 * time.Second, Handler: func(_ context.Context, _ Peer, frame []byte) ([]byte, error) {
			ran.Add(1)
			return frame, nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- s.Serve(ctx, l) }()
		t.Cleanup(func() { cancel(); <-done })
	})
	ctx, cancel := testCall(t)
	defer cancel()
	started := time.Now()
	got, err := c.ExchangeFrameContext(ctx, []byte("hello"))
	<-opened
	if err != nil || string(got) != "hello" {
		t.Fatalf("the call after the listener came: %q %v", got, err)
	}
	if took := time.Since(started); took < listenerComesLater || ran.Load() != 1 {
		t.Fatalf("answered after %s, the request ran %d times", took, ran.Load())
	}
	t.Logf("answered %s after the call, the listener came at %s", time.Since(started), listenerComesLater)
}

// A dial that sent anything is not repeated: a peer that ends the
// connection during the handshake sees one connection, and the call fails.
func TestDialThatSentIsNotRepeated(t *testing.T) {
	server, client := credentials(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			// The client's hello arrived; the peer ends the connection.
			_, _ = conn.Read(make([]byte, 1))
			conn.Close()
		}
	}()
	c, err := (Dialer{TLS: client, Admit: remoteTestPin(t, server), RetryRefused: true}).Client(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := testCall(t)
	defer cancel()
	if _, err := c.ExchangeFrameContext(ctx, []byte("hello")); err == nil {
		t.Fatalf("a handshake the peer ended: %v", err)
	}
	if n := accepted.Load(); n != 1 {
		t.Fatalf("the peer saw %d connections for one call", n)
	}
}

// A peer with no listener ends the call at the caller's deadline as not
// sent; without RetryRefused it ends at the refusal.
func TestRefusedDialEndsAtTheCallersDeadline(t *testing.T) {
	server, client := credentials(t)
	address := freeAddress(t)
	for _, retry := range []bool{false, true} {
		var asked atomic.Int32
		alive := func() <-chan struct{} { asked.Add(1); return nil }
		c, err := (Dialer{TLS: client, Admit: remoteTestPin(t, server), RetryRefused: retry, Alive: alive}).Client(address)
		if err != nil {
			t.Fatal(err)
		}
		parent, cancel := testCall(t)
		ctx, end := context.WithTimeout(parent, listenerComesLater)
		_, err = c.ExchangeFrameContext(ctx, []byte("hello"))
		reached := ctx.Err() != nil
		end()
		cancel()
		if !errors.Is(err, listen.ErrRequestNotSent) || errors.Is(err, listen.ErrRequestUncertain) {
			t.Fatalf("retry %t: a peer with no listener: %v", retry, err)
		}
		if reached != retry || (asked.Load() > 0) != retry {
			t.Fatalf("retry %t: the caller's deadline reached %t, sign of life asked %d times", retry, reached, asked.Load())
		}
	}
}

// A dial that paused several times asks for the peer's sign of life at each
// pause and connects once the peer listens and shows itself.
func TestSignOfLifeEndsThePause(t *testing.T) {
	server, client := credentials(t)
	address := freeAddress(t)
	alive := make(chan struct{})
	var pauses atomic.Int32
	c, err := (Dialer{TLS: client, Admit: remoteTestPin(t, server), RetryRefused: true, Alive: func() <-chan struct{} {
		pauses.Add(1)
		return alive
	}}).Client(address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := testCall(t)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.ExchangeFrameContext(ctx, []byte("hello"))
		done <- err
	}()
	// Wait until the dial has paused often enough that its pause is long.
	for pauses.Load() < 4 {
		select {
		case err := <-done:
			t.Fatalf("the call ended before the listener: %v", err)
		case <-ctx.Done():
			t.Fatal("the dial never paused")
		case <-time.After(refusedFirstPause):
		}
	}
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	s := Server{TLS: server, Admit: remoteTestPin(t, client), Timeout: 30 * time.Second, Handler: func(_ context.Context, _ Peer, frame []byte) ([]byte, error) { return frame, nil }}
	serving, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- s.Serve(serving, l) }()
	defer func() { stop(); <-served }()
	seen := pauses.Load()
	close(alive)
	if err := <-done; err != nil {
		t.Fatalf("the call after the sign of life: %v", err)
	}
	t.Logf("pauses before the sign of life %d, in all %d", seen, pauses.Load())
}
