package budget

import (
	"context"
	"runtime"
)

// Calls shares a process's calls in flight on one channel among its
// readers. Take waits for a slot, TryTake takes one only if it is free now,
// and Give returns one. Free reports whether the reader could take a slot
// now, and Share how many calls the reader may have in flight now.
type Calls interface {
	Take(ctx context.Context) error
	TryTake() bool
	Give()
	Free() bool
	Share() int
}

// Window is how many reads a reader may have started and not yet used: its
// share of calls, or one per processor without calls.
func Window(calls Calls) int {
	if calls == nil {
		return runtime.GOMAXPROCS(0)
	}
	return max(calls.Share(), 1)
}

type callsKey struct{}

// WithCalls makes the reads under ctx take their calls from calls.
func WithCalls(ctx context.Context, calls Calls) context.Context {
	return context.WithValue(ctx, callsKey{}, calls)
}

// CallsOf answers the calls of ctx, or nil.
func CallsOf(ctx context.Context) Calls {
	c, _ := ctx.Value(callsKey{}).(Calls)
	return c
}
