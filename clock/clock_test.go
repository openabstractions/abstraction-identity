package clock

import (
	"sync/atomic"
	"testing"
	"time"
)

// The wall clock the code reads goes back 15 seconds, then forward 30: the
// steadied time keeps counting elapsed time, a deadline set before the
// corrections falls due neither early nor late, and no duration is negative.
func TestCorrectedClockMovesNoDeadline(t *testing.T) {
	var offset atomic.Int64
	c := New(func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
	start := time.Now()
	t0 := c.Now()
	deadline := t0.Add(time.Hour)
	for _, shift := range []time.Duration{-15 * time.Second, 15 * time.Second, 15 * time.Second} {
		offset.Add(int64(shift))
		elapsed := time.Since(start)
		got := c.Now().Sub(t0)
		if d := got - elapsed; d < -50*time.Millisecond || d > 50*time.Millisecond {
			t.Fatalf("after a shift of %v the steadied time moved %v in %v elapsed", shift, got, elapsed)
		}
		if !c.Now().Before(deadline) {
			t.Fatal("a deadline an hour away fell due after a clock correction")
		}
		if d := c.Since(t0); d < 0 {
			t.Fatalf("a duration is negative: %v", d)
		}
	}
	if d := c.Since(t0.Add(time.Minute)); d != 0 {
		t.Fatalf("a stored time in the future gave %v, wanted 0", d)
	}
	offset.Add(int64(10 * time.Minute))
	if got := c.Now().Sub(t0); got < 10*time.Minute {
		t.Fatalf("a correction of minutes was not followed: %v", got)
	}
}
