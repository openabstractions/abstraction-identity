package listen

import (
	"testing"
	"time"
)

func hasMonotonic(t time.Time) bool { return t.Round(0) != t }

// An idle deadline lands on a whole second of the wall clock and keeps the
// monotonic reading, so it falls due after the idle limit has elapsed when
// the wall clock is corrected in between.
func TestIdleDeadlineFollowsElapsedTime(t *testing.T) {
	const idle = 5 * time.Second
	c := &channelSession{s: &session{l: &sessionListener{opts: SessionOptions{Idle: idle}}}}
	before := time.Now()
	d := c.idleDeadline()
	if !hasMonotonic(d) {
		t.Fatal("the idle deadline lost its monotonic reading")
	}
	if d.Nanosecond() != 0 {
		t.Fatalf("the idle deadline %v is not a whole second", d)
	}
	if left := d.Sub(before); left < idle || left > idle+time.Second {
		t.Fatalf("the idle deadline is %v away, wanted between %v and %v", left, idle, idle+time.Second)
	}
	w := roundUp(before, writeSlack)
	if !hasMonotonic(w) || w.Sub(before) <= 0 || w.Sub(before) > writeSlack {
		t.Fatalf("a write deadline rounded to %v from %v", w, before)
	}
}

// A session's expiry keeps the monotonic readings of the binding's times, so
// expired counts elapsed time.
func TestSessionExpiryFollowsElapsedTime(t *testing.T) {
	boundAt := time.Now()
	for _, evidence := range []time.Time{{}, boundAt.Add(time.Minute)} {
		deadline := sessionDeadline(boundAt, time.Hour, evidence)
		if !hasMonotonic(deadline) {
			t.Fatalf("the session deadline from evidence %v lost its monotonic reading", evidence)
		}
		s := &session{expires: deadline}
		if s.expired() {
			t.Fatal("a fresh session expired")
		}
	}
	if s := (&session{expires: boundAt}); !s.expired() {
		t.Fatal("a session at its deadline is not expired")
	}
}
