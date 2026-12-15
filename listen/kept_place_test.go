package listen

import (
	"context"
	"runtime"
	"testing"
)

// keptPlaceAccount gives the test a fresh account with room for 16 charges
// per caller and a CallerShare of 2, and returns it with a holder that has
// four declared waits: twice its share, so under pressure its waits are
// bounded by their count at the start.
func keptPlaceAccount(t *testing.T) (*heldAccount, RequestCaller, []func(bool)) {
	t.Helper()
	had := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(had) })
	withHeldRoom(t, 16)
	a := heldBytes
	holder := RequestCaller{kind: "local", account: "a", program: "holder"}
	var releases []func(bool)
	for range 4 {
		release, err := a.waitCharged(t.Context(), holder)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	return a, holder, releases
}

// heldOf reports caller's waits and connections in charges.
func heldOf(a *heldAccount, caller RequestCaller) (waits, connections int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.waits[caller] / waitCharge, (a.callers[caller] - a.waits[caller]) / waitCharge
}

// waitForRoom starts a wait of caller and returns once it waits for room;
// its release arrives on the channel when it enters.
func waitForRoom(t *testing.T, a *heldAccount, caller RequestCaller) <-chan func(bool) {
	t.Helper()
	entered := make(chan func(bool), 1)
	go func() {
		release, err := a.waitCharged(t.Context(), caller)
		if err != nil {
			t.Error(err)
			close(entered)
			return
		}
		entered <- release
	}()
	for waiting := 0; waiting == 0; runtime.Gosched() {
		a.mu.Lock()
		waiting = a.roomWaiting[caller]
		a.mu.Unlock()
		if t.Context().Err() != nil {
			t.Fatal("the wait never waited for room")
		}
	}
	return entered
}

// stillWaiting fails when the wait for room entered, and reports, under
// the account's lock, that the bound holds it back.
func stillWaiting(t *testing.T, a *heldAccount, caller RequestCaller, entered <-chan func(bool), why string) {
	t.Helper()
	select {
	case <-entered:
		t.Fatal(why)
	default:
	}
	a.mu.Lock()
	held := a.pressedLocked(caller)
	a.mu.Unlock()
	if !held {
		t.Fatal(why, "(the bound no longer holds it back)")
	}
}

// Under memory pressure a declared wait that ends keeps its place for its
// caller. The renewal's connection is admitted against the place while the
// caller's connections are full, and the renewal takes the place at once,
// ahead of that caller's wait for room: the caller's waits never pass their
// count at the start.
func TestAWaitEndingUnderPressureKeepsItsPlaceForItsCaller(t *testing.T) {
	a, holder, releases := keptPlaceAccount(t)
	setMemoryPressure(true)
	t.Cleanup(func() { setMemoryPressure(false) })
	entered := waitForRoom(t, a, holder)

	// One wait ends at its maximum: its place stays the holder's, and the
	// waiting wait does not take it.
	releases[0](true)
	if waits, _ := heldOf(a, holder); waits != 4 {
		t.Fatalf("an ended wait freed its place under pressure: %d waits of 4", waits)
	}
	stillWaiting(t, a, holder, entered, "a wait for room took the place an ended wait kept")

	// The holder's connections fill their bound (CallerShare more than
	// CallerShare); the renewal's connection is still admitted, against
	// the one kept place, and only one is.
	var connections []func()
	for {
		release, ok := a.chargeNew(holder, false)
		if !ok {
			break
		}
		connections = append(connections, release)
	}
	if len(connections) != 4 {
		t.Fatalf("the holder's connections took %d places under pressure, want 4", len(connections))
	}
	lent, ok := a.chargeNew(holder, true)
	if !ok {
		t.Fatal("the renewal's connection was refused while its caller kept a place")
	}
	if _, ok := a.chargeNew(holder, true); ok {
		t.Fatal("a second connection was admitted against one kept place")
	}
	if _, conns := heldOf(a, holder); conns != 4 {
		t.Fatalf("the lent connection added bytes: %d connections", conns)
	}

	// The renewal takes the kept place at once, with no room to wait for.
	short, cancel := context.WithCancel(t.Context())
	cancel()
	renewed, err := a.waitCharged(short, holder)
	if err != nil {
		t.Fatal("the renewal of an ended wait was refused:", err)
	}
	lent()
	if waits, _ := heldOf(a, holder); waits != 4 {
		t.Fatalf("the renewal moved the holder's waits to %d of 4", waits)
	}
	stillWaiting(t, a, holder, entered, "the wait for room entered beside the renewal")
	for _, release := range connections {
		release()
	}
	renewed(false)
	release, ok := <-entered
	if !ok {
		t.FailNow()
	}
	release(false)
	for _, r := range releases[1:] {
		r(false)
	}
	if waits, conns := heldOf(a, holder); waits != 0 || conns != 0 {
		t.Fatalf("%d waits and %d connections stayed charged after every one ended", waits, conns)
	}
}

// A connection that ends under pressure frees a connection place only: the
// caller's wait for room stays out, until one of its waits is cancelled.
func TestAConnectionEndingUnderPressureAdmitsNoWait(t *testing.T) {
	a, holder, releases := keptPlaceAccount(t)
	connection, ok := a.chargeNew(holder, false)
	if !ok {
		t.Fatal("the holder found no room for a connection")
	}
	setMemoryPressure(true)
	t.Cleanup(func() { setMemoryPressure(false) })
	entered := waitForRoom(t, a, holder)

	connection()
	stillWaiting(t, a, holder, entered, "a connection's end let a wait in under pressure")
	if waits, conns := heldOf(a, holder); waits != 4 || conns != 0 {
		t.Fatalf("after the connection ended the holder has %d waits and %d connections", waits, conns)
	}

	// The wait that can enter does, once a wait is cancelled.
	releases[0](false)
	release, ok := <-entered
	if !ok {
		t.FailNow()
	}
	release(false)
	for _, r := range releases[1:] {
		r(false)
	}
}

// A wait that its caller cancels under pressure frees its place, and the
// caller's wait for room takes it.
func TestACancelledWaitFreesItsPlace(t *testing.T) {
	a, holder, releases := keptPlaceAccount(t)
	setMemoryPressure(true)
	t.Cleanup(func() { setMemoryPressure(false) })
	entered := waitForRoom(t, a, holder)

	releases[0](false)
	release, ok := <-entered
	if !ok {
		t.FailNow()
	}
	if waits, _ := heldOf(a, holder); waits != 4 {
		t.Fatalf("the holder has %d waits after a cancelled wait's place was taken, want 4", waits)
	}
	a.mu.Lock()
	kept := len(a.kept[keptKey(holder)])
	a.mu.Unlock()
	if kept != 0 {
		t.Fatalf("a cancelled wait kept %d places", kept)
	}
	release(false)
	for _, r := range releases[1:] {
		r(false)
	}
}

// The end of the pressure frees every kept place, and the wait for room
// enters then.
func TestPressureEndFreesKeptPlaces(t *testing.T) {
	a, holder, releases := keptPlaceAccount(t)
	setMemoryPressure(true)
	entered := waitForRoom(t, a, holder)
	for _, r := range releases {
		r(true)
	}
	if waits, _ := heldOf(a, holder); waits != 4 {
		t.Fatalf("ended waits left %d places of 4 under pressure", waits)
	}
	stillWaiting(t, a, holder, entered, "a wait for room took a kept place")

	setMemoryPressure(false)
	release, ok := <-entered
	if !ok {
		t.FailNow()
	}
	if waits, _ := heldOf(a, holder); waits != 1 {
		t.Fatalf("after the pressure %d waits are charged, want the one that entered", waits)
	}
	release(true)
	if waits, conns := heldOf(a, holder); waits != 0 || conns != 0 {
		t.Fatalf("a wait ending after the pressure kept its place: %d waits, %d connections", waits, conns)
	}
}

// Kept places are their caller's own. Another caller has all its room while
// the holder keeps places, and unproven programs of one account share their
// kept places with the bytes they carry.
func TestKeptPlacesLeaveOtherCallersRoom(t *testing.T) {
	a, _, releases := keptPlaceAccount(t)
	setMemoryPressure(true)
	t.Cleanup(func() { setMemoryPressure(false) })
	for _, r := range releases {
		r(true)
	}

	other := RequestCaller{kind: "local", account: "b", program: "other"}
	var others []func()
	for {
		release, ok := a.charge(other)
		if !ok {
			break
		}
		others = append(others, release)
	}
	if len(others) != 16 {
		t.Fatalf("another caller found room for %d charges beside the kept places, want 16", len(others))
	}
	if _, ok := a.chargeNew(other, true); ok {
		t.Fatal("another caller's connection was admitted against the holder's kept places")
	}
	for _, release := range others {
		release()
	}

	first := RequestCaller{kind: "local", account: "c", program: "unproven-1", unproven: true}
	second := RequestCaller{kind: "local", account: "c", program: "unproven-2", unproven: true}
	ended, err := a.waitCharged(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	ended(true)
	short, cancel := context.WithCancel(t.Context())
	cancel()
	renewed, err := a.waitCharged(short, second)
	if err != nil {
		t.Fatal("an unproven program of the account could not take the account's kept place:", err)
	}
	if waits, _ := heldOf(a, first); waits != 0 {
		t.Fatalf("the place stayed counted for the program that ended its wait: %d", waits)
	}
	if waits, _ := heldOf(a, second); waits != 1 {
		t.Fatalf("the program that took the place holds %d waits, want 1", waits)
	}
	renewed(false)
}
