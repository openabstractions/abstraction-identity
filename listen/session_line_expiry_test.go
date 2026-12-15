package listen

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// lineExpiryAge is the binding age the test gives its session: short, so the
// request outlives it while it waits for a place.
const lineExpiryAge = 40 * time.Millisecond

// A session request that waits in the host's line past its binding age is
// never dispatched.
func TestSessionRequestPastItsAgeInTheLineIsNotDispatched(t *testing.T) {
	const maxAge = lineExpiryAge
	endpoint := framedEndpoint(t)
	raw, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(raw, SessionOptions{MaxAge: maxAge})
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	free, holding := make(chan struct{}), make(chan struct{}, 1)
	var late atomic.Int64
	serveAdmitted(ctx, l, NewCallAdmission(1), func(k *FramedCall) []byte {
		if string(k.Frame) == "hold" {
			holding <- struct{}{}
			<-free
		} else {
			late.Add(1)
		}
		return k.Frame
	})
	held := make(chan error, 1)
	go func() {
		_, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("hold"))
		held <- err
	}()
	<-holding
	answered := make(chan error, 1)
	go func() {
		_, err := (FrameClient{Endpoint: endpoint, Sessions: true, noChannel: true}).ExchangeFrameContext(ctx, []byte("late"))
		answered <- err
	}()
	waitLine(t, ctx, nil)
	time.Sleep(maxAge * 2)
	close(free)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if err := <-answered; !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("the caller of a request past its age read %v, not a busy answer it may send again", err)
	}
	if n := late.Load(); n != 0 {
		t.Fatalf("%d requests dispatched after their session's age passed in the line", n)
	}
}

// A caller whose request failed its recheck and that never hangs up gives
// the host's place back at the stalled-I/O limit.
func TestARefusedCallerThatStaysGivesItsPlaceBack(t *testing.T) {
	const maxAge = 40 * time.Millisecond
	defer SetIOIdle(testIdle)()
	endpoint := framedEndpoint(t)
	raw, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(raw, SessionOptions{MaxAge: maxAge})
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	free, holding := make(chan struct{}), make(chan struct{}, 1)
	serveAdmitted(ctx, l, NewCallAdmission(1), func(k *FramedCall) []byte {
		if string(k.Frame) == "hold" {
			holding <- struct{}{}
			<-free
		}
		return k.Frame
	})
	go func() {
		//unchecked: the held call ends with the test
		(FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("hold"))
	}()
	<-holding
	conn, err := dialFramed(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := writeUint32(conn, sessionFlag|4); err != nil {
		t.Fatal(err)
	}
	if ack, _, err := readUint32(conn); err != nil || ack != sessionAccept {
		t.Fatalf("session acknowledgement %#x, %v", ack, err)
	}
	if _, err := conn.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	waitLine(t, ctx, nil)
	pastExpiry := 2 * maxAge
	<-time.After(pastExpiry)
	close(free)
	if answer, _, err := readUint32(conn); err != nil || answer != callRefused {
		t.Fatalf("the refused caller read %#x, %v", answer, err)
	}
	reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("next"))
	if err != nil || string(reply) != "next" {
		t.Fatalf("the next call while the refused caller stays connected: %q %v", reply, err)
	}
}
