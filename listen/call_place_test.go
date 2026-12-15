package listen

import (
	"context"
	"testing"
)

// testConn is a connection a test admits; each one is its own pointer.
type testConn struct{}

func (*testConn) Close() error { return nil }

// admitted takes a place for a new connection of caller and claims it, as
// ReceiveFramed does once the request is whole.
func admitted(t *testing.T, a CallAdmission, caller RequestCaller) *Place {
	t.Helper()
	conn := &testConn{}
	p, ok := a.TakePlace(conn)
	if !ok {
		t.Fatal("call refused")
	}
	if err := claimPlace(atOnce, conn, caller, 1); err != nil {
		t.Fatal(err)
	}
	return p
}

var appA, appB = RequestCaller{kind: "local", program: "a"}, RequestCaller{kind: "local", program: "b"}

// A handler that only waits gives its place back: another call is admitted
// during the wait, and the waiting call takes a place again before it returns.
func TestWaitWithoutPlaceAdmitsAnotherCall(t *testing.T) {
	admission := NewCallAdmission(1)
	first := admitted(t, admission, appA)
	defer first.Release()
	ctx := WithPlace(t.Context(), first)
	second := &testConn{}
	admission.TakePlace(second)
	if err := claimPlace(atOnce, second, appA, 1); err != context.Canceled {
		t.Fatalf("a second call beside a held place: %v", err)
	}
	err := WaitWithoutPlace(ctx, func() error {
		admitted(t, admission, appB).Release()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	third := &testConn{}
	admission.TakePlace(third)
	if err := claimPlace(atOnce, third, appA, 1); err != context.Canceled {
		t.Fatalf("the waiting call did not take its place back: %v", err)
	}
}

// eightyWaits is more waits than a host has places.
const eightyWaits = 80

// Eighty waits without a place from one caller all run, and the host still
// admits another caller's call during them.
func TestEightyWaitsFromOneCallerRun(t *testing.T) {
	admission := NewCallAdmission(4)
	release := make(chan struct{})
	waiting := make(chan struct{}, eightyWaits)
	ended := make(chan error, eightyWaits)
	for range eightyWaits {
		p := admitted(t, admission, appA)
		go func() {
			// The handler returns after its wait, giving its place back.
			defer p.Release()
			ended <- WaitWithoutPlace(WithPlace(t.Context(), p), func() error {
				waiting <- struct{}{}
				<-release
				return nil
			})
		}()
		select {
		case <-waiting:
		case <-t.Context().Done():
			t.Fatal("a wait did not start")
		}
	}
	admitted(t, admission, appB).Release()
	close(release)
	for range eightyWaits {
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
	}
}

// Where the system reports no memory pressure, one caller's waits without a
// place stop at its share, and another caller's wait still runs.
func TestWaitsKeepTheirShareWithoutAPressureSource(t *testing.T) {
	underPressure()
	had := pressureSource.Swap(false)
	defer pressureSource.Store(had)
	share := CallerShare()
	admission := NewCallAdmission(2)
	release := make(chan struct{})
	waiting := make(chan struct{})
	ended := make(chan error, share)
	for range share {
		p := admitted(t, admission, appA)
		go func() {
			defer p.Release()
			ended <- WaitWithoutPlace(WithPlace(t.Context(), p), func() error {
				waiting <- struct{}{}
				<-release
				return nil
			})
		}()
		<-waiting
	}
	extra := admitted(t, admission, appA)
	if err := WaitWithoutPlace(WithPlace(t.Context(), extra), func() error { return nil }); err != ErrWaitShare {
		t.Fatalf("a wait past the caller's share: %v", err)
	}
	extra.Release()
	other := admitted(t, admission, appB)
	if err := WaitWithoutPlace(WithPlace(t.Context(), other), func() error { return nil }); err != nil {
		t.Fatalf("another caller's wait: %v", err)
	}
	other.Release()
	close(release)
	for range share {
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
	}
}
