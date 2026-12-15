package testwait

import "testing"

func TestForReturnsTheEvent(t *testing.T) {
	signal := make(chan int, 1)
	signal <- 7
	if got := For(t, "the fixture's value", signal); got != 7 {
		t.Fatalf("got %d", got)
	}
	n := 0
	Until(t, "the third check", func() bool { n++; return n == 3 })
	if !Deadline(t).After(Deadline(t).Add(-1)) {
		t.Fatal("no deadline")
	}
}
