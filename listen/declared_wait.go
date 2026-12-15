package listen

import (
	"context"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/callwait"
)

// declaredWaitKey is the context key under which a call's WaitContext
// carries the call itself. Generated dispatch reads it with this string, so it
// needs no import of this package.
const declaredWaitKey = "openabstractions.declared-wait"

// DeclaredWait runs a method declared as a wait. Its call is charged
// waitCharge against its caller's request bytes from start to end, and runs
// without the host's place. A wait that finds no room waits for room up to
// limit, or the call's own time when limit is zero; at limit, run is called
// with expired set, so the method answers as if its event had not come, and
// holds neither room nor place.
func (k *FramedCall) DeclaredWait(limit time.Duration, run func(expired bool) error) error {
	ctx := k.WaitContext()
	caller := k.requestCaller()
	room := ctx
	if limit > 0 {
		var cancel context.CancelFunc
		room, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	// The wait for room also ends when the call's session binding expires.
	if at, ok := k.conn.(interface{ requestExpires() time.Time }); ok {
		if end := at.requestExpires(); !end.IsZero() {
			var cancel context.CancelFunc
			room, cancel = context.WithDeadline(room, end)
			defer cancel()
		}
	}
	charged := func() error {
		release, err := heldBytes.waitCharged(room, caller)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := k.recheckAdmission(); err != nil {
				_, err = k.notDispatched(k.Frame, err)
				return err
			}
			return run(true)
		}
		// A wait that ran and ended by itself, answered or at its maximum,
		// keeps its place for its caller under pressure; one its caller
		// ended, or one that did not run, frees it.
		ended := false
		defer func() { release(ended) }()
		// A wait that waited for room is checked again before it runs.
		if err := k.recheckAdmission(); err != nil {
			_, err = k.notDispatched(k.Frame, err)
			return err
		}
		k.charged.Store(true)
		defer k.charged.Store(false)
		err = run(false)
		ended = ctx.Err() == nil
		return err
	}
	return k.withoutPlace(ctx, charged)
}

// withoutPlace runs fn with the call's place given back, and takes it again
// before it returns. A call without a place runs fn as it is.
func (k *FramedCall) withoutPlace(ctx context.Context, fn func() error) error {
	if k.place == nil {
		return fn()
	}
	// The place is given back before the wait for room.
	return WaitWithoutPlace(WithPlace(ctx, k.place), fn)
}

// WaitUnplaced runs wait inside the call's handler without the call's place
// and charged against its caller's request bytes, as DeclaredWait charges a
// declared wait. When no room comes before ctx ends, wait does not run and
// the error is returned.
func (k *FramedCall) WaitUnplaced(ctx context.Context, wait func() error) error {
	caller := k.requestCaller()
	return k.withoutPlace(ctx, func() error {
		release, err := heldBytes.waitCharged(ctx, caller)
		if err != nil {
			return err
		}
		ended := false
		defer func() { release(ended) }()
		k.charged.Store(true)
		defer k.charged.Store(false)
		err = wait()
		ended = ctx.Err() == nil
		return err
	})
}

// DispatchContext is ctx carrying call, so that generated dispatch under it
// runs a method declared as a wait through call's DeclaredWait. Every host
// dispatches a received call under it.
func DispatchContext(ctx context.Context, call *FramedCall) context.Context {
	ctx = context.WithValue(ctx, callwait.Key{}, call)
	ctx = identity.WithCallPeer(ctx, call)
	return context.WithValue(ctx, declaredWaitKey, call)
}

// CallContext is the context a host dispatches a received call under: it
// carries only call, because the call's cancellation and deadline reach its
// handler through call.WaitContext.
func CallContext(call *FramedCall) context.Context {
	return DispatchContext(context.Background(), call)
}

// ChargedWait reports whether the call's declared wait is running under its
// charge. Observation gates read it from the call's wait context and take no
// waiter slot for such a wait.
func (k *FramedCall) ChargedWait() bool { return k.charged.Load() }

// Placed takes the call's place back through its host's line and runs fn.
// When fn reports the wait over, the call keeps its place for the rest of
// its handler; otherwise the place is given back. A call without a place
// runs fn as it is.
func (k *FramedCall) Placed(fn func() (over bool)) error {
	p := k.place
	if p == nil {
		fn()
		return nil
	}
	l := p.a.line()
	if err := l.queue(k.WaitContext(), p); err != nil {
		return err
	}
	if fn() {
		return nil
	}
	l.mu.Lock()
	p.mu.Lock()
	p.leaveLocked(l)
	p.mu.Unlock()
	l.grantLocked(p.a)
	l.mu.Unlock()
	return nil
}

func (k *FramedCall) requestCaller() RequestCaller {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.binding == nil {
		return RequestCaller{}
	}
	return k.callerOf(k.binding)
}
