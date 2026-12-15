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
type heldAccount struct {
	perCaller int64
	mu        sync.Mutex
	callers   map[RequestCaller]int64
	// freed is closed and replaced whenever a charge is released.
	freed chan struct{}
	// roomWaiting counts each caller's charges waiting for room.
	roomWaiting map[RequestCaller]int
	// full marks callers refused for want of room since they last had it.
	full map[RequestCaller]bool
	// pressed holds, while memory is under pressure, each caller's charge
	// when the pressure began; nil outside pressure.
	pressed map[RequestCaller]int64
	// refusing counts each full caller's new connections read only to be
	// answered busy.
	refusing map[RequestCaller]int
}

func newHeldAccount(perCaller int64) *heldAccount {
	return &heldAccount{perCaller: perCaller, callers: map[RequestCaller]int64{}, freed: make(chan struct{}),
		roomWaiting: map[RequestCaller]int{}, full: map[RequestCaller]bool{}, refusing: map[RequestCaller]int{}}
}

// heldBytes is this process's account of held calls.
var heldBytes = newHeldAccount(callerRequestBytes)

// charge takes waitCharge for caller if it has room now.
func (a *heldAccount) charge(caller RequestCaller) (release func(), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.chargeLocked(caller)
}

func (a *heldAccount) chargeLocked(caller RequestCaller) (func(), bool) {
	if a.callers[caller]+waitCharge > a.perCaller || !unprovenBytes.take(caller, waitCharge) {
		return nil, false
	}
	a.callers[caller] += waitCharge
	delete(a.full, caller)
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.callers[caller] -= waitCharge; a.callers[caller] <= 0 {
				delete(a.callers, caller)
			}
			unprovenBytes.give(caller, waitCharge)
			close(a.freed)
			a.freed = make(chan struct{})
		})
	}, true
}

// chargeWaiting takes waitCharge for caller, waiting for room until ctx
// ends. While any charge of caller waits for room, caller's new connections
// are answered busy.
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
		// when it began; a wait that ends frees room for the next.
		// Connections are bounded apart from waits (chargeNew), so a call
		// that frees memory or cancels fits unless the caller's own
		// connections fill the extra room.
		if !a.pressedLocked(caller) {
			if release, ok := a.chargeLocked(caller); ok {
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
// is full: it has no room, or a charge of it waits for room.
func (a *heldAccount) chargeNew(caller RequestCaller) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Under pressure a wait may be held back only by the pressure; its
	// caller's new connections, such as a call that frees memory or
	// cancels, still get in.
	if a.roomWaiting[caller] > 0 && !memoryPressure.Load() {
		return nil, false
	}
	// Under pressure a caller's connections grow to its level at the start,
	// or CallerShare charges if that is more, and CallerShare more: a call
	// that frees memory or cancels fits unless the caller's own connections
	// fill the extra room, and a flood stops.
	if a.pressed != nil {
		share := int64(CallerShare()) * waitCharge
		if a.callers[caller]+waitCharge > max(a.pressed[caller], share)+share {
			return nil, false
		}
	}
	return a.chargeLocked(caller)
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

// logFull logs the first refusal for want of room since caller last had room.
// held reports the bytes caller holds and the bytes all callers hold.
func (a *heldAccount) held(caller RequestCaller) (callerBytes, allBytes int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range a.callers {
		allBytes += n
	}
	return a.callers[caller], allBytes
}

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
// each caller's charge is recorded; at its end every charge waiting for room
// tries again.
func (a *heldAccount) pressure(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if on {
		a.pressed = make(map[RequestCaller]int64, len(a.callers))
		for c, n := range a.callers {
			a.pressed[c] = n
		}
		return
	}
	a.pressed = nil
	close(a.freed)
	a.freed = make(chan struct{})
}

// pressedLocked reports whether caller's next charge would grow it past its
// charge at the start of the pressure, or past CallerShare charges if that
// is more. The caller holds a.mu.
func (a *heldAccount) pressedLocked(caller RequestCaller) bool {
	if a.pressed == nil {
		return false
	}
	limit := max(a.pressed[caller], int64(CallerShare())*waitCharge)
	return a.callers[caller]+waitCharge > limit
}
