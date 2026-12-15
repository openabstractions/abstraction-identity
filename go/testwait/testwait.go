// Package testwait waits in tests for an event until the test's own
// deadline, so a loaded machine slows a test without failing it.
package testwait

import (
	"context"
	"testing"
	"time"
)

// fallback bounds a wait when go test runs without -timeout.
const fallback = 10 * time.Minute

// Deadline is a little before the test's own deadline, leaving room for the
// failure report: a twentieth of the time left, at least a second.
func Deadline(t testing.TB) time.Time {
	t.Helper()
	deadline, ok := deadlineOf(t)
	if !ok {
		return time.Now().Add(fallback)
	}
	margin := max(time.Until(deadline)/20, time.Second)
	return deadline.Add(-margin)
}

func deadlineOf(t testing.TB) (time.Time, bool) {
	if d, ok := t.(interface{ Deadline() (time.Time, bool) }); ok {
		return d.Deadline()
	}
	return time.Time{}, false
}

// Context ends at Deadline and with the test.
func Context(t testing.TB) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithDeadline(t.Context(), Deadline(t))
}

// For waits for a value on signal until Deadline and fails the test naming
// what it waited for.
func For[T any](t testing.TB, what string, signal <-chan T) T {
	t.Helper()
	ctx, cancel := Context(t)
	defer cancel()
	select {
	case v := <-signal:
		return v
	case <-ctx.Done():
		t.Fatalf("waited until the test's deadline for %s", what)
		var zero T
		return zero
	}
}

// Until polls check until it holds or Deadline passes, for a state with no
// event to wait on, and fails the test naming what it waited for.
func Until(t testing.TB, what string, check func() bool) {
	t.Helper()
	ctx, cancel := Context(t)
	defer cancel()
	pause := time.Millisecond
	for !check() {
		select {
		case <-ctx.Done():
			t.Fatalf("waited until the test's deadline for %s", what)
		case <-time.After(pause):
		}
		pause = min(2*pause, 50*time.Millisecond)
	}
}
