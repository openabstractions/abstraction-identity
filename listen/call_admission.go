package listen

import (
	"context"
	"errors"
	"io"
	"reflect"
	"runtime"
	"sync"
)

// CallAdmission bounds handlers from a whole request through their return.
// Transport close and handshake failure do not release the handler's
// admission.
type CallAdmission chan struct{}

// NewCallAdmission constructs a nonblocking handler bound. A limit below one is
// a programming error; each host supplies its existing finite limit.
func NewCallAdmission(limit int) CallAdmission {
	if limit < 1 {
		panic("listen: call admission limit must be positive")
	}
	return make(CallAdmission, limit)
}

// pendingAdmissions maps a connection given to Take or TakePlace to the place
// ReceiveFramed claims once the connection's request is whole. A request
// still arriving holds no place, so a slow caller keeps no other caller out;
// CallerShare bounds one caller's reads instead.
var pendingAdmissions sync.Map // connection -> *Place

func trackable(connection io.Closer) bool {
	return connection != nil && reflect.TypeOf(connection).Comparable()
}

// Take admits a connection whose handler the caller starts. ReceiveFramed
// claims the handler's place once the request is whole; with every place
// held the request waits in the admission's line. The caller
// defers release until the handler returns; release is idempotent. admitted
// is false only for a connection that cannot be tracked and finds every
// place held; that connection is closed.
func (a CallAdmission) Take(connection io.Closer) (release func(), admitted bool) {
	p, ok := a.TakePlace(connection)
	if !ok {
		return nil, false
	}
	return p.Release, true
}

// Place is one handler's place in a CallAdmission. A handler that only waits
// gives it back for the wait with WaitWithoutPlace, so a caller whose calls
// wait keeps no other caller out.
type Place struct {
	a      CallAdmission
	key    any
	mu     sync.Mutex
	held   bool
	done   bool
	caller RequestCaller
	size   int64
	// pressed marks a call admitted from the line under pressure that was
	// not small.
	pressed bool
}

// TakePlace is Take returning the place itself. The caller defers Release
// until the handler returns, and passes the place to the handler with
// WithPlace.
func (a CallAdmission) TakePlace(connection io.Closer) (*Place, bool) {
	if trackable(connection) {
		p := &Place{a: a, key: connection}
		pendingAdmissions.Store(connection, p)
		return p, true
	}
	select {
	case a <- struct{}{}:
		return &Place{a: a, held: true}, true
	default:
		//unchecked: the connection is refused; no caller remains to receive a close error
		connection.Close()
		return nil, false
	}
}

// placeLine is one admission's line of whole requests that found every place
// held. A freed place goes to the waiting caller holding the fewest call bytes
// in this admission, and each caller's requests go in arrival order.
type placeLine struct {
	mu      sync.Mutex
	// pressed counts running calls admitted from the line under pressure
	// that were not small.
	pressed int
	seq     uint64
	waiting []*placeWaiter
	bytes   map[RequestCaller]int64
}

type placeWaiter struct {
	p       *Place
	seq     uint64
	granted chan struct{}
}

var admissionLines sync.Map // CallAdmission -> *placeLine

func (a CallAdmission) line() *placeLine {
	l, _ := admissionLines.LoadOrStore(a, &placeLine{bytes: map[RequestCaller]int64{}})
	return l.(*placeLine)
}

// grantLocked gives free places to waiters, fairest first. Under memory
// pressure a small call still runs at once, a heavier one waits, and the
// fairest waiter runs whenever no call admitted from the line under pressure
// is running, so the line never stands still. The caller holds l.mu.
func (l *placeLine) grantLocked(a CallAdmission) {
	for len(l.waiting) > 0 {
		pressure := memoryPressure.Load()
		best := -1
		for i, w := range l.waiting {
			if pressure && w.p.size > int64(DefaultMaxFrame) && l.pressed > 0 {
				continue
			}
			if best < 0 || l.fairer(w, l.waiting[best]) {
				best = i
			}
		}
		if best < 0 {
			return
		}
		select {
		case a <- struct{}{}:
		default:
			return
		}
		w := l.waiting[best]
		l.waiting = append(l.waiting[:best], l.waiting[best+1:]...)
		w.p.mu.Lock()
		w.p.held = true
		if pressure && w.p.size > int64(DefaultMaxFrame) {
			w.p.pressed = true
			l.pressed++
		}
		w.p.mu.Unlock()
		close(w.granted)
	}
}

// fairer reports whether w goes before x: its caller holds fewer call bytes,
// or the same and it arrived first.
func (l *placeLine) fairer(w, x *placeWaiter) bool {
	bw, bx := l.bytes[w.p.caller], l.bytes[x.p.caller]
	return bw < bx || bw == bx && w.seq < x.seq
}

// claimPlace takes the place Take promised connection, for caller and a
// request of size bytes. With every place held the request waits in the
// line until a place frees or the context waiting makes ends; it then
// returns that context's error and nothing is dispatched. A connection Take
// never saw claims nothing.
func claimPlace(waiting func() (context.Context, context.CancelFunc), connection io.Closer, caller RequestCaller, size int64) error {
	if !trackable(connection) {
		return nil
	}
	v, ok := pendingAdmissions.LoadAndDelete(connection)
	if !ok {
		return nil
	}
	p := v.(*Place)
	l := p.a.line()
	l.mu.Lock()
	p.mu.Lock()
	p.key = nil
	p.caller = caller
	p.size = size
	if p.done {
		p.mu.Unlock()
		l.mu.Unlock()
		return context.Canceled
	}
	l.bytes[caller] += size
	underPressure()
	p.mu.Unlock()
	l.seq++
	w := &placeWaiter{p: p, seq: l.seq, granted: make(chan struct{})}
	l.waiting = append(l.waiting, w)
	l.grantLocked(p.a)
	l.mu.Unlock()
	select {
	case <-w.granted:
		return nil
	default:
	}
	ctx, cancel := waiting()
	defer cancel()
	select {
	case <-w.granted:
		return nil
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, x := range l.waiting {
		if x == w {
			l.waiting = append(l.waiting[:i], l.waiting[i+1:]...)
			return ctx.Err()
		}
	}
	// Granted as ctx ended: the place is held and Release gives it back.
	return ctx.Err()
}

// Release gives the place back for good. It is idempotent.
func (p *Place) Release() {
	l := p.a.line()
	l.mu.Lock()
	defer l.mu.Unlock()
	p.mu.Lock()
	if p.key != nil {
		pendingAdmissions.CompareAndDelete(p.key, p)
		p.key = nil
	}
	freed := p.held
	if p.pressed {
		p.pressed = false
		l.pressed--
	}
	if p.held {
		<-p.a
		p.held = false
	}
	if !p.done && p.size != 0 {
		if l.bytes[p.caller] -= p.size; l.bytes[p.caller] <= 0 {
			delete(l.bytes, p.caller)
		}
	}
	p.done = true
	p.mu.Unlock()
	if freed {
		l.grantLocked(p.a)
	}
}

// CallerShare is how many requests one caller may have being read at once.
func CallerShare() int { return runtime.GOMAXPROCS(0) }

// ErrWaitShare is the refusal of a wait whose caller already has
// CallerShare waits without a place in the same admission, on a system that
// reports no memory pressure to bound them.
var ErrWaitShare = errors.New("listen: this caller already has its share of waiting calls")

// waitShares counts each caller's waits without a place, per admission.
type waitShares struct {
	mu sync.Mutex
	n  map[RequestCaller]int
}

var admissionWaits sync.Map // CallAdmission -> *waitShares

func (a CallAdmission) waits() *waitShares {
	w, _ := admissionWaits.LoadOrStore(a, &waitShares{n: map[RequestCaller]int{}})
	return w.(*waitShares)
}

func (w *waitShares) take(caller RequestCaller) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n[caller] >= CallerShare() {
		return false
	}
	w.n[caller]++
	return true
}

func (w *waitShares) give(caller RequestCaller) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n[caller]--; w.n[caller] <= 0 {
		delete(w.n, caller)
	}
}

type placeKey struct{}

// WithPlace gives a handler's context its place.
func WithPlace(ctx context.Context, p *Place) context.Context {
	return context.WithValue(ctx, placeKey{}, p)
}

// WaitWithoutPlace runs wait, a wait that holds nothing a handler needs a
// place for, with the handler's place given back. It takes the place again
// before it returns; if ctx ends first it returns ctx's error and wait's
// result is dropped. A context without a place runs wait as it is.
func WaitWithoutPlace(ctx context.Context, wait func() error) error {
	p, _ := ctx.Value(placeKey{}).(*Place)
	if p == nil {
		return wait()
	}
	p.mu.Lock()
	if !p.held || p.done {
		p.mu.Unlock()
		return wait()
	}
	if !pressureReported() {
		shares, caller := p.a.waits(), p.caller
		if !shares.take(caller) {
			p.mu.Unlock()
			return ErrWaitShare
		}
		defer shares.give(caller)
	}
	<-p.a
	p.held = false
	p.mu.Unlock()
	l := p.a.line()
	l.mu.Lock()
	l.grantLocked(p.a)
	l.mu.Unlock()
	err := wait()
	select {
	case p.a <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	p.mu.Lock()
	if p.done {
		<-p.a
		p.mu.Unlock()
		l.mu.Lock()
		l.grantLocked(p.a)
		l.mu.Unlock()
		return ctx.Err()
	}
	p.held = true
	p.mu.Unlock()
	return err
}
