// Package callwait names the context key under which a received call carries
// itself to the code it runs. Only code that holds the call sets it; an
// observation gate reads it to learn whether the call's wait is charged.
package callwait

import "context"

// Key is the context key; its value is the received call.
type Key struct{}

// Charged is what a received call reports: true while its declared wait runs
// under its caller's charge.
type Charged interface{ ChargedWait() bool }

// Placed is what a received call that waits without its place offers: it
// takes the place back through the host's line and runs fn. When fn reports
// the wait is over, the call keeps the place for the rest of its handler;
// otherwise it gives the place back.
type Placed interface {
	Placed(fn func() (over bool)) error
}

// Lifetime is what a received call offers for a wait inside its handler: a
// context that ends when the caller hangs up or the host closes.
type Lifetime interface {
	WaitContext() context.Context
}

// Unplaced is what a received call offers for a wait inside its handler that
// holds nothing its place is for: wait runs without the place and under the
// call's waiting charge. When no room for the charge comes before ctx ends,
// wait does not run and the error is returned.
type Unplaced interface {
	WaitUnplaced(ctx context.Context, wait func() error) error
}
