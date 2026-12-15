package listen

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// Two unproven programs of one account are two callers, each its process; a
// process OA could not open names no caller of its own.
func TestUnprovenProcessesAreSeparateCallers(t *testing.T) {
	start := time.Now()
	a := unprovenProgram(identity.Process{PID: 10, StartTime: start}, nil)
	b := unprovenProgram(identity.Process{PID: 11, StartTime: start}, nil)
	later := unprovenProgram(identity.Process{PID: 10, StartTime: start.Add(time.Second)}, nil)
	if a == "" || a == b || a == later {
		t.Fatalf("processes named %q, %q and %q", a, b, later)
	}
	if got := unprovenProgram(identity.Process{PID: 12}, nil); got != "" {
		t.Fatalf("a process without a start time named %q", got)
	}
	if got := unprovenProgram(identity.Process{PID: 13, StartTime: start}, errors.New("unproven")); got != "" {
		t.Fatalf("an unproven process named %q", got)
	}
}

// Unproven processes of one account share one account bound: with room for
// 8 charges, four of them hold at most 8 together, and a proven program of
// the same account still has its own 8.
func TestMoreUnprovenProcessesBringNoMoreRoom(t *testing.T) {
	withHeldRoom(t, 8)
	had := unprovenBytes
	unprovenBytes = newUnprovenAccounts(8 * waitCharge)
	defer func() { unprovenBytes = had }()
	held := 0
	for i := range 4 {
		caller := RequestCaller{kind: "local", account: "windows:S-1", program: unprovenProgram(identity.Process{PID: 100 + i, StartTime: time.Now()}, nil), unproven: true}
		for {
			if _, ok := heldBytes.charge(caller); !ok {
				break
			}
			held++
		}
	}
	if held != 8 {
		t.Fatalf("four unproven processes held %d charges, want 8", held)
	}
	proven := RequestCaller{kind: "local", account: "windows:S-1", program: "proven"}
	for i := range 8 {
		if _, ok := heldBytes.charge(proven); !ok {
			t.Fatalf("the proven program found no room for charge %d", i+1)
		}
	}
	// Large requests share the same account bound, here 8 charges' worth
	// already held.
	unprovenBytes = newUnprovenAccounts(16 * mib)
	table := newRequestTable(16*mib, 64*mib)
	for i := range 2 {
		caller := RequestCaller{kind: "local", account: "windows:S-1", program: unprovenProgram(identity.Process{PID: 200 + i, StartTime: time.Now()}, nil), unproven: true}
		want := error(nil)
		if i == 1 {
			want = ErrRequestBusy
		}
		if _, err := table.Take(caller, 10*mib); err != want {
			t.Fatalf("unproven process %d's large request: %v, want %v", i, err, want)
		}
	}
}

// A wait of an unproven process held back by its account's bound enters its
// wait once another unproven process of the account ends a large request.
func TestAccountRoomWakesAWaitingUnprovenWait(t *testing.T) {
	withHeldRoom(t, 8)
	had := unprovenBytes
	unprovenBytes = newUnprovenAccounts(2 * waitCharge)
	defer func() { unprovenBytes = had }()
	process := func(pid int) RequestCaller {
		return RequestCaller{kind: "local", account: "windows:S-1", program: unprovenProgram(identity.Process{PID: pid, StartTime: time.Now()}, nil), unproven: true}
	}
	a, b := process(300), process(301)
	table := newRequestTable(16*mib, 64*mib)
	large, err := table.take(a, waitCharge)
	if err != nil {
		t.Fatal(err)
	}
	held, ok := heldBytes.charge(a)
	if !ok {
		t.Fatal("process A found no room for its wait")
	}
	defer held()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	entered := make(chan error, 1)
	go func() {
		release, err := heldBytes.chargeWaiting(ctx, b)
		if release != nil {
			release()
		}
		entered <- err
	}()
	for {
		heldBytes.mu.Lock()
		waiting := heldBytes.roomWaiting[b]
		heldBytes.mu.Unlock()
		if waiting > 0 {
			break
		}
		select {
		case err := <-entered:
			t.Fatalf("process B's wait did not wait for room: %v", err)
		case <-time.After(testIdle / 10):
		}
	}
	large()
	if err := <-entered; err != nil {
		t.Fatalf("process B's wait did not enter its wait when room came back: %v", err)
	}
}
