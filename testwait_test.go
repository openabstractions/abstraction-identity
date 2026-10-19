package identity

import (
	"context"
	"testing"
	"time"
)

// filePollInterval paces tests that wait on a file a launchd fixture writes,
// where no OS signal reports the write. The fixtures write within tens of
// milliseconds of their stage, so 20 ms keeps the wait within one write.
const filePollInterval = 20 * time.Millisecond

// testWaitFallback bounds a wait when go test runs without -timeout.
const testWaitFallback = 10 * time.Minute

// testDeadline is the test's own deadline less a second for the report, or
// testWaitFallback from now when the run has none.
func testDeadline(t *testing.T) time.Time {
	t.Helper()
	if deadline, ok := t.Deadline(); ok {
		return deadline.Add(-time.Second)
	}
	return time.Now().Add(testWaitFallback)
}

// testContext ends at testDeadline and with the test.
func testContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithDeadline(t.Context(), testDeadline(t))
}
