package testwait

import (
	"testing"
	"time"
)

func TestForReturnsTheEvent(t *testing.T) {
	signal := make(chan int, 1)
	signal <- 7
	if got := For(t, "the fixture's value", signal); got != 7 {
		t.Fatalf("got %d", got)
	}
	n := 0
	Until(t, "the third check", func() bool { n++; return n == 3 })
	// One value: a second call lies later, by a twentieth of the time that
	// passed between the two.
	got := Deadline(t)
	if !got.After(time.Now()) {
		t.Fatalf("deadline %v is not ahead", got)
	}
	if own, ok := t.Deadline(); ok && !got.Before(own) {
		t.Fatalf("deadline %v is not before the test's own %v", got, own)
	}
}
