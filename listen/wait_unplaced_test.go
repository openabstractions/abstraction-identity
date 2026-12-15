package listen

import (
	"context"
	"testing"
)

// A wait inside a handler run through WaitUnplaced gives back the call's
// place: with a pool of one, another call is admitted while it waits, and the
// wait runs under the call's charge.
func TestWaitUnplacedHoldsNoPlace(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	a := NewCallAdmission(1)
	p := admitted(t, a, appA)
	defer p.Release()
	call := &FramedCall{place: p}
	other := make(chan error, 1)
	err := call.WaitUnplaced(ctx, func() error {
		if !call.ChargedWait() {
			t.Error("the wait ran without its charge")
		}
		q, err := claimFor(ctx, a, appB)
		if err == nil {
			q.Release()
		}
		other <- err
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Fatalf("another call was not admitted during the wait: %v", err)
	}
}
