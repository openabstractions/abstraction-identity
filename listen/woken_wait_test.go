package listen

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// startWaits starts n waits of caller on a, each holding no place until wake
// closes, and returns their results. Each wait counts itself in running
// while it holds its place again.
func startWaits(t *testing.T, ctx context.Context, a CallAdmission, caller RequestCaller, n int, wake <-chan struct{}, running, most *atomic.Int32) <-chan error {
	t.Helper()
	ended := make(chan error, n)
	waiting := make(chan struct{})
	for range n {
		p := admitted(t, a, caller)
		go func() {
			defer p.Release()
			err := WaitWithoutPlace(WithPlace(ctx, p), func() error {
				waiting <- struct{}{}
				<-wake
				return nil
			})
			if err == nil {
				now := running.Add(1)
				for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
				}
				running.Add(-1)
			}
			ended <- err
		}()
		<-waiting
	}
	return ended
}

// claimFor claims a place for caller, waiting in the line until ctx ends.
func claimFor(ctx context.Context, a CallAdmission, caller RequestCaller) (*Place, error) {
	conn := &testConn{}
	p, ok := a.TakePlace(conn)
	if !ok {
		return nil, errors.New("call refused")
	}
	waiting := func() (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }
	if err := claimPlace(waiting, conn, caller, 1); err != nil {
		p.Release()
		return nil, err
	}
	return p, nil
}

// Woken waits take their place back through the line: with the pool full,
// 100 waits wake at once, no more than the pool runs together, and every one
// answers as places free.
func TestWokenWaitTakesItsPlaceThroughTheLine(t *testing.T) {
	const pool, waits = 4, 100
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	a := NewCallAdmission(pool)
	var running, most atomic.Int32
	wake := make(chan struct{})
	ended := startWaits(t, ctx, a, appA, waits, wake, &running, &most)
	var full []*Place
	for range pool {
		full = append(full, admitted(t, a, appB))
	}
	close(wake)
	for _, p := range full {
		p.Release()
	}
	for range waits {
		select {
		case err := <-ended:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("a woken wait never took its place back")
		}
	}
	if m := most.Load(); m > pool {
		t.Fatalf("%d woken waits ran together on %d places", m, pool)
	}
}

// Another app that keeps the pool full with one small call after another
// does not hold back woken waits: all 80 answer.
func TestWokenWaitsPassAnAppKeepingThePoolFull(t *testing.T) {
	const pool, waits = 4, 80
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	a := NewCallAdmission(pool)
	var running, most atomic.Int32
	wake := make(chan struct{})
	ended := startWaits(t, ctx, a, appA, waits, wake, &running, &most)
	busy, stop := context.WithCancel(ctx)
	defer stop()
	for range pool {
		go func() {
			for busy.Err() == nil {
				p, err := claimFor(busy, a, appB)
				if err != nil {
					return
				}
				p.Release()
			}
		}()
	}
	close(wake)
	for range waits {
		select {
		case err := <-ended:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("woken waits were held back by another app's calls")
		}
	}
}

// A woken wait whose time ends in the line leaves it with its context's
// error and takes no place.
func TestWokenWaitLeavesTheLineAtItsTime(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	a := NewCallAdmission(1)
	p := admitted(t, a, appA)
	defer p.Release()
	waitCtx, leave := context.WithCancel(ctx)
	woke := make(chan struct{})
	ended := make(chan error, 1)
	go func() {
		ended <- WaitWithoutPlace(WithPlace(waitCtx, p), func() error {
			close(woke)
			<-waitCtx.Done()
			return nil
		})
	}()
	<-woke
	holder := admitted(t, a, appB)
	defer holder.Release()
	leave()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a wait whose time ended in the line: %v", err)
	}
	l := a.line()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.waiting) != 0 {
		t.Fatalf("%d left in the line", len(l.waiting))
	}
}
