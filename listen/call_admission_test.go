package listen

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

type closedConnection struct{ closed atomic.Bool }

func (c *closedConnection) Close() error { c.closed.Store(true); return nil }

// at once is a wait in the line that ends at once: a claim that finds every
// place held returns context.Canceled.
func atOnce() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx, cancel
}

// takeWhole admits connection as a host does and claims its place as
// ReceiveFramed does once the request is whole, waiting in the line not at all.
func takeWhole(gate CallAdmission, connection *closedConnection) (release func(), err error) {
	release, _ = gate.Take(connection)
	if err = claimPlace(atOnce, connection, appA, 1); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func TestAdmissionEarlyCloseDoesNotReleaseHandlerAndReleaseIsReusable(t *testing.T) {
	gate := NewCallAdmission(1)
	first := &closedConnection{}
	release, err := takeWhole(gate, first)
	if err != nil {
		t.Fatal("initial admission refused")
	}
	first.Close() // A failed handshake closes transport before its handler returns.
	if _, err := takeWhole(gate, &closedConnection{}); err != context.Canceled {
		t.Fatal("early close freed a running handler")
	}
	var joins sync.WaitGroup
	for range 10 {
		joins.Add(1)
		go func() { defer joins.Done(); release() }()
	}
	joins.Wait()
	finish, err := takeWhole(gate, &closedConnection{})
	if err != nil {
		t.Fatal("completed handler slot not reusable")
	}
	finish()
}

func TestAdmissionSaturationBoundsConcurrentHandlers(t *testing.T) {
	const limit = 4
	gate := NewCallAdmission(limit)
	var releases []func()
	for range limit {
		release, err := takeWhole(gate, &closedConnection{})
		if err != nil {
			t.Fatal("capacity lost")
		}
		releases = append(releases, release)
	}
	var calls sync.WaitGroup
	for range 1000 {
		calls.Add(1)
		go func() {
			defer calls.Done()
			if _, err := takeWhole(gate, &closedConnection{}); err != context.Canceled {
				t.Error("saturation admitted an excess handler")
			}
		}()
	}
	calls.Wait()
	for _, release := range releases {
		release()
	}
}

// A request still arriving holds no place: any number of connections are
// taken while the host's places are free.
func TestAdmissionHoldsNoPlaceWhileARequestArrives(t *testing.T) {
	gate := NewCallAdmission(1)
	var releases []func()
	for range 40 {
		release, admitted := gate.Take(&closedConnection{})
		if !admitted {
			t.Fatal("an arriving request was refused")
		}
		releases = append(releases, release)
	}
	finish, err := takeWhole(gate, &closedConnection{})
	if err != nil {
		t.Fatalf("a whole request found the place held: %v", err)
	}
	finish()
	for _, release := range releases {
		release()
	}
}
