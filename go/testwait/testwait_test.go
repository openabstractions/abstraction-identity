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

// A binary with a long -timeout still ends one wait after longest.
func TestDeadlineIsBoundedForALongBinary(t *testing.T) {
	long := binaryWithDeadline{t, time.Now().Add(longest * 12)}
	if ahead := time.Until(Deadline(long)); ahead > longest || ahead < longest*9/10 {
		t.Fatalf("a wait lasts %v", ahead)
	}
	short := binaryWithDeadline{t, time.Now().Add(longest / 10)}
	if ahead := time.Until(Deadline(short)); ahead >= longest/10 {
		t.Fatalf("a wait of %v outlasts the test", ahead)
	}
}

type binaryWithDeadline struct {
	testing.TB
	at time.Time
}

func (b binaryWithDeadline) Deadline() (time.Time, bool) { return b.at, true }
