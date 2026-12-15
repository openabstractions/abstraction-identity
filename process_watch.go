package identity

import "context"

// WatchProcessInstanceEnd returns a channel that is closed when the process
// instance p ends. It refuses a p whose PID names another process than the
// one created at p.StartTime, and a process it cannot open; the refusal
// matches [ErrPeerGone] when p is known to have ended. The watch and
// what it holds end with ctx; the channel then stays open.
func WatchProcessInstanceEnd(ctx context.Context, p Process) (<-chan struct{}, error) {
	ended, _, err := watchProcessInstanceEnd(ctx, p)
	return ended, err
}

// WatchProcessInstanceOutcome is [WatchProcessInstanceEnd] that also reports
// a watch that fails after it started: failed then receives the cause once,
// and ended stays open. The caller can no longer learn the end from this
// watch and reads whether the process runs by other means.
func WatchProcessInstanceOutcome(ctx context.Context, p Process) (ended <-chan struct{}, failed <-chan error, err error) {
	return watchProcessInstanceEnd(ctx, p)
}
