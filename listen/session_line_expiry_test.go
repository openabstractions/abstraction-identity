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
