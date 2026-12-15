package listen

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// customDialer is the client shape a runtime leaf route and an engine endpoint
// client use: it dials its own connection for every call.
func customDialer(endpoint string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) { return dialFramed(ctx, endpoint) }
}

// TestCustomDialerLargeRequestFollowsTheStatedSize sends a request over 1 MiB
// through a custom dialer to an endpoint that states 4 MiB: it arrives
// byte-equal, and one over the stated size is refused before it is written.
func TestCustomDialerLargeRequestFollowsTheStatedSize(t *testing.T) {
	const stated = 4 * mib
	table := NewRequestTable()
	s := serveLarge(t, SessionOptions{Capabilities: CapabilityTimeout, MaxRequest: stated, Requests: table}, 20*time.Second)
	client := FrameClient{Endpoint: s.endpoint, Dialer: customDialer(s.endpoint)}

	mustDigest(t, client, largeFrame(0, 4*mib))
	mustDigest(t, client, []byte("small"))
	waitHeld(t, table, 0)

	before := s.witness.bytes.Load()
	calls := s.calls.Load()
	if _, err := client.ExchangeFrame(make([]byte, stated+1)); !errors.Is(err, ErrFrameTooLarge) ||
		!errors.Is(err, ErrRequestNotSent) || errors.Is(err, ErrRequestUncertain) {
		t.Fatalf("over the stated size: %v", err)
	}
	if err := client.WriteFrame(make([]byte, stated+1)); !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("one-way over the stated size: %v", err)
	}
	if got := s.witness.bytes.Load() - before; got != 8 {
		t.Fatalf("the endpoint read %d bytes of two refused requests, want only their 4-byte hellos", got)
	}
	if s.calls.Load() != calls {
		t.Fatal("a refused request reached the handler")
	}
}

// TestCustomDialerLargeRequestToAnUnstatedEndpoint keeps today's size when the
// endpoint states none: a small request answers and a large one is too_large
// with nothing of it sent.
func TestCustomDialerLargeRequestToAnUnstatedEndpoint(t *testing.T) {
	s := serveLarge(t, SessionOptions{Capabilities: CapabilityTimeout}, 20*time.Second)
	client := FrameClient{Endpoint: s.endpoint, Dialer: customDialer(s.endpoint)}

	mustDigest(t, client, []byte("small chat"))
	before := s.witness.bytes.Load()
	if _, err := client.ExchangeFrame(largeFrame(0, 4*mib)); !errors.Is(err, ErrFrameTooLarge) ||
		!errors.Is(err, ErrRequestNotSent) || errors.Is(err, ErrRequestUncertain) {
		t.Fatalf("over an unstated endpoint: %v", err)
	}
	if got := s.witness.bytes.Load() - before; got != 4 {
		t.Fatalf("the endpoint read %d bytes, want only the 4-byte hello", got)
	}
}

// TestCustomDialerLargeRequestBusyIsCertain fills the receiver's share: the
// next large request over the custom dialer reads busy with nothing dispatched.
func TestCustomDialerLargeRequestBusyIsCertain(t *testing.T) {
	table := newRequestTable(4*mib, 8*mib)
	s := serveLarge(t, SessionOptions{Capabilities: CapabilityTimeout, MaxRequest: 4 * mib, Requests: table}, 20*time.Second)
	client := FrameClient{Endpoint: s.endpoint, Dialer: customDialer(s.endpoint)}

	done := make(chan error, 1)
	go func() {
		_, err := client.ExchangeFrame(largeFrame(holdByte, 3*mib))
		done <- err
	}()
	<-s.held
	calls := s.calls.Load()
	if _, err := client.ExchangeFrame(largeFrame(0, 2*mib)); !errors.Is(err, ErrRequestBusy) ||
		!errors.Is(err, ErrRequestNotSent) || errors.Is(err, ErrRequestUncertain) || errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("over the receiver's share: %v", err)
	}
	if s.calls.Load() != calls {
		t.Fatal("a refused request reached the handler")
	}
	close(s.let)
	if err := <-done; err != nil {
		t.Fatalf("the held call: %v", err)
	}
	waitHeld(t, table, 0)
	mustDigest(t, client, largeFrame(0, 4*mib))
}
