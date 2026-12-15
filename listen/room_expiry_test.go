package listen

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// A session's declared wait that waits for room past its binding age ends
// with the binding, and its handler never runs.
func TestWaitForRoomEndsWithItsSessionBinding(t *testing.T) {
	const maxAge = 60 * time.Millisecond
	withHeldRoom(t, 1)
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	release, waiting := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	holder := serveWaits(t, ctx, release, waiting)
	go func() {
		//unchecked: this wait holds the caller's room and ends with the test
		(FrameClient{Endpoint: holder, noChannel: true}).ExchangeFrameContext(ctx, []byte("wait"))
	}()
	<-waiting
	var ran atomic.Int64
	s := serveSessions(t, SessionOptions{MaxAge: maxAge}, framingNeed, func(k *FramedCall) error {
		return k.DeclaredWait(0, func(bool) error {
			ran.Add(1)
			return k.Reply([]byte("ran"))
		})
	})
	started := time.Now()
	_, err := (FrameClient{Endpoint: s.endpoint, Sessions: true, noChannel: true}).ExchangeFrameContext(ctx, []byte("late"))
	if !errors.Is(err, ErrRequestBusy) || ran.Load() != 0 {
		t.Fatalf("a wait for room past its binding ran %d times: %v", ran.Load(), err)
	}
	if took := time.Since(started); took > 10*maxAge {
		t.Fatalf("the wait for room outlived its binding: %v", took)
	}
}
