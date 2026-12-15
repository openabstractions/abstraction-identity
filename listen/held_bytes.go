package listen

import (
	"context"
	"log"
	"sync"
)

// waitCharge is what one held call is charged against its caller's request
// bytes: a declared wait for its whole run, a connection waiting unread until
// its read starts, and an open channel while it is open. It covers the
// measured memory of a waiting call.
const waitCharge = 32 << 10

// heldAccount counts each caller's held calls in bytes. It bounds one caller
// only; held calls never count against a total, so one caller's waits never
// delay another's.
//
// A caller's held calls are of two kinds with different lifetimes: declared
// waits, which last long and are renewed, and connections (unread ones and
// open channels), which are short. Each kind is counted apart, and the
// caller's bytes are their sum.
type heldAccount struct {
	perCaller int64
	mu        sync.Mutex
	// callers holds each caller's bytes: its waits and its connections.
	callers map[RequestCaller]int64
	// waits holds the part of callers that is declared waits, kept places
	// included.
	waits map[RequestCaller]int64
	// freed is closed and replaced whenever a charge is released.
	freed chan struct{}
	// roomWaiting counts each caller's charges waiting for room.
	roomWaiting map[RequestCaller]int
	// full marks callers refused for want of room since they last had it.
	full map[RequestCaller]bool
	// pressed holds, while memory is under pressure, each caller's waits and
	// connections when the pressure began; nil outside pressure.
	pressed map[RequestCaller]heldLevel
	// pressedSince counts the pressures begun, so a lend of an earlier
	// pressure is not returned to a later one.
	pressedSince uint64
	// refusing counts each full caller's new connections read only to be
	// answered busy.
	refusing map[RequestCaller]int
	// kept holds, under pressure, the places of declared waits that ended,
	// by keptKey: each entry names the caller whose bytes and waits still
	// count the place, until a renewal takes it or the pressure ends.
	kept map[RequestCaller][]RequestCaller
	// lent counts, by keptKey, the kept places a renewal's unread
	// connection is admitted against.
	lent map[RequestCaller]int
}

// heldLevel is one caller's held bytes of each kind.
type heldLevel struct{ waits, connections int64 }

func newHeldAccount(perCaller int64) *heldAccount {
	return &heldAccount{perCaller: perCaller, callers: map[RequestCaller]int64{}, waits: map[RequestCaller]int64{},
		freed: make(chan struct{}), roomWaiting: map[RequestCaller]int{}, full: map[RequestCaller]bool{},
		refusing: map[RequestCaller]int{}, kept: map[RequestCaller][]RequestCaller{}, lent: map[RequestCaller]int{}}
}

// heldBytes is this process's account of held calls.
var heldBytes = newHeldAccount(callerRequestBytes)

// keptKey is the key of caller's kept places: unproven programs of one
// account share one count, and also share kept places.
func keptKey(caller RequestCaller) RequestCaller {
	if shared, ok := caller.shared(); ok {
		return shared
	}
	return caller
}

// charge takes waitCharge for a connection of caller if it has room now.
func (a *heldAccount) charge(caller RequestCaller) (release func(), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.chargeLocked(caller, false)
}

// chargeLocked takes waitCharge for caller, counted as a wait when wait is
// set and as a connection otherwise. The caller holds a.mu.
func (a *heldAccount) chargeLocked(caller RequestCaller, wait bool) (func(), bool) {
	if a.callers[caller]+waitCharge > a.perCaller || !unprovenBytes.take(caller, waitCharge) {
		return nil, false
	}
	a.callers[caller] += waitCharge
	if wait {
		a.waits[caller] += waitCharge
	}
	delete(a.full, caller)
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.freeLocked(caller, wait)
		})
	}, true
}

// freeLocked frees one of caller's charges, a wait when wait is set, and
// wakes the waits for room. The caller holds a.mu.
func (a *heldAccount) freeLocked(caller RequestCaller, wait bool) {
	if a.callers[caller] -= waitCharge; a.callers[caller] <= 0 {
		delete(a.callers, caller)
	}
	if wait {
		if a.waits[caller] -= waitCharge; a.waits[caller] <= 0 {
			delete(a.waits, caller)
		}
	}
	unprovenBytes.give(caller, waitCharge)
	close(a.freed)
	a.freed = make(chan struct{})
}

// waitCharged takes waitCharge for a declared wait of caller, waiting for
// room until ctx ends. A wait of caller that ended under pressure kept its
// place: the next wait takes that place at once, before any wait of caller
// waiting for room, and caller's waits stay the same.
//
// release is given whether the wait ended by itself, answered or at its own
// maximum. Such a wait keeps its place for its caller while the pressure
// lasts. A wait that its caller cancelled, or whose connection broke before
// the answer, frees its place.
func (a *heldAccount) waitCharged(ctx context.Context, caller RequestCaller) (release func(ended bool), err error) {
	a.mu.Lock()
	key := keptKey(caller)
	if places := a.kept[key]; len(places) > 0 {
		owner := places[len(places)-1]
		if a.kept[key] = places[:len(places)-1]; len(a.kept[key]) == 0 {
			delete(a.kept, key)
		}
		if owner != caller {
			// Another unproven program of the account kept it: the place
			// moves to this caller with its bytes.
			a.moveWaitLocked(owner, caller)
		}
		a.mu.Unlock()
		return a.waitRelease(caller), nil
	}
	a.mu.Unlock()
	if _, err := a.chargeWaiting(ctx, caller); err != nil {
		return nil, err
	}
	return a.waitRelease(caller), nil
}

// moveWaitLocked moves one wait's charge from one caller to another of the
// same account bound. The caller holds a.mu.
func (a *heldAccount) moveWaitLocked(from, to RequestCaller) {
	if a.callers[from] -= waitCharge; a.callers[from] <= 0 {
		delete(a.callers, from)
	}
	if a.waits[from] -= waitCharge; a.waits[from] <= 0 {
		delete(a.waits, from)
	}
	a.callers[to] += waitCharge
	a.waits[to] += waitCharge
}

// waitRelease is the release of a wait of caller already counted: under
// pressure a wait that ended by itself keeps its place, and otherwise the
// place is freed.
func (a *heldAccount) waitRelease(caller RequestCaller) func(ended bool) {
	var once sync.Once
	return func(ended bool) {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if ended && a.pressed != nil {
				key := keptKey(caller)
				a.kept[key] = append(a.kept[key], caller)
				return
			}
			a.freeLocked(caller, true)
		})
	}
}

// chargeWaiting takes waitCharge for a wait of caller, waiting for room
// until ctx ends. While any charge of caller waits for room, caller's new
// connections are answered busy.
func (a *heldAccount) chargeWaiting(ctx context.Context, caller RequestCaller) (func(), error) {
	a.mu.Lock()
	a.roomWaiting[caller]++
	defer func() {
		if a.roomWaiting[caller]--; a.roomWaiting[caller] <= 0 {
			delete(a.roomWaiting, caller)
		}
		a.mu.Unlock()
	}()
	for {
		// Room comes back when a held call of this process ends, or, for an
		// unproven caller, when its account's large request ends. Both are
		// taken before the try, so a release after it still wakes this wait.
		freed, accountFreed := a.freed, unprovenBytes.freedNow()
		// Under pressure a caller's waits grow no further than they were
		// when it began; a wait that its caller ends frees room for the
		// next. Connections are bounded apart (chargeNew), and a connection
		// that ends lets no wait in.
		if !a.pressedLocked(caller) {
			if release, ok := a.chargeLocked(caller, true); ok {
				return release, nil
			}
		}
		a.mu.Unlock()
		select {
		case <-freed:
			a.mu.Lock()
		case <-accountFreed:
			a.mu.Lock()
		case <-ctx.Done():
			a.mu.Lock()
			return nil, ctx.Err()
		}
	}
}

// chargeNew takes waitCharge for a new connection of caller, unless caller
// is full: it has no room, or a charge of it waits for room. Under pressure
// a full caller holding a kept place has an unread connection admitted
// against that place when lend is set: a renewal arrives on a new
// connection, and its frame converts the place into its wait.
func (a *heldAccount) chargeNew(caller RequestCaller, lend bool) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Under pressure a wait may be held back only by the pressure; its
	// caller's new connections, such as a call that frees memory or
	// cancels, still get in.
	if a.roomWaiting[caller] > 0 && !memoryPressure.Load() {
		return nil, false
	}
	if a.pressed != nil {
		// Under pressure a caller's connections grow to their level at the
		// start, or CallerShare charges if that is more, and CallerShare
		// more: a call that frees memory or cancels fits unless the caller's
		// own connections fill the extra room, and a flood stops.
		share := int64(CallerShare()) * waitCharge
		connections := a.callers[caller] - a.waits[caller]
		if connections+waitCharge <= max(a.pressed[caller].connections, share)+share {
			if release, ok := a.chargeLocked(caller, false); ok {
				return release, true
			}
		}
		if lend {
			return a.lendLocked(caller)
		}
		return nil, false
	}
	return a.chargeLocked(caller, false)
}

// lendLocked admits a connection of caller against one of its kept places
// not yet lent, adding no bytes. The caller holds a.mu.
func (a *heldAccount) lendLocked(caller RequestCaller) (func(), bool) {
	key := keptKey(caller)
	if a.lent[key] >= len(a.kept[key]) {
		return nil, false
	}
	a.lent[key]++
	since := a.pressedSince
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.pressedSince != since || a.lent[key] == 0 {
				return
			}
			if a.lent[key]--; a.lent[key] == 0 {
				delete(a.lent, key)
			}
		})
	}, true
}

// chargeRefusal admits a full caller's new connection to be read and
// answered busy, CallerShare of them at once; past that it is closed unread.
func (a *heldAccount) chargeRefusal(caller RequestCaller) (func(), bool) {
	// Unproven programs of one account share one count.
	if shared, ok := caller.shared(); ok {
		caller = shared
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refusing[caller] >= CallerShare() {
		return nil, false
	}
	a.refusing[caller]++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.refusing[caller]--; a.refusing[caller] <= 0 {
				delete(a.refusing, caller)
			}
		})
	}, true
}

// held reports the bytes caller holds and the bytes all callers hold.
func (a *heldAccount) held(caller RequestCaller) (callerBytes, allBytes int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range a.callers {
		allBytes += n
	}
	return a.callers[caller], allBytes
}

// logFull logs the first refusal for want of room since caller last had room.
func (a *heldAccount) logFull(caller RequestCaller) {
	a.mu.Lock()
	first := !a.full[caller]
	a.full[caller] = true
	held := a.callers[caller]
	a.mu.Unlock()
	if first {
		log.Printf("listen: %v holds %d bytes of held calls, its whole share; its new connections are refused busy until one ends", caller, held)
	}
}

// pressure starts or ends memory pressure for the account. At its start
// each caller's waits and connections are recorded; at its end every kept
// place is freed and every charge waiting for room tries again.
func (a *heldAccount) pressure(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if on {
		if a.pressed != nil {
			return
		}
		a.pressedSince++
		a.pressed = make(map[RequestCaller]heldLevel, len(a.callers))
		for c, n := range a.callers {
			a.pressed[c] = heldLevel{waits: a.waits[c], connections: n - a.waits[c]}
		}
		return
	}
	if a.pressed == nil {
		return
	}
	a.pressed = nil
	for _, places := range a.kept {
		for _, owner := range places {
			if a.callers[owner] -= waitCharge; a.callers[owner] <= 0 {
				delete(a.callers, owner)
			}
			if a.waits[owner] -= waitCharge; a.waits[owner] <= 0 {
				delete(a.waits, owner)
			}
			unprovenBytes.give(owner, waitCharge)
		}
	}
	clear(a.kept)
	clear(a.lent)
	close(a.freed)
	a.freed = make(chan struct{})
}

// pressedLocked reports whether caller's next wait would grow its waits past
// their count at the start of the pressure, or past CallerShare charges if
// that is more. The caller holds a.mu.
func (a *heldAccount) pressedLocked(caller RequestCaller) bool {
	if a.pressed == nil {
		return false
	}
	limit := max(a.pressed[caller].waits, int64(CallerShare())*waitCharge)
	return a.waits[caller]+waitCharge > limit
}
