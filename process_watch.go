package identity

import "context"

// WatchProcessInstanceEnd returns a channel that is closed when the process
// instance p ends. It refuses a p whose PID names another process than the
// one created at p.StartTime, and a process it cannot open. The watch and
// what it holds end with ctx; the channel then stays open.
func WatchProcessInstanceEnd(ctx context.Context, p Process) (<-chan struct{}, error) {
	return watchProcessInstanceEnd(ctx, p)
}
