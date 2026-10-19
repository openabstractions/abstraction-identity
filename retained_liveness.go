package identity

import (
	"net"
	"sync/atomic"
)

// Only independently owned pins supply this query. It does not reopen paths,
// refresh identity or wait for the captured process.
type retainedProcessProbe interface {
	retainedAlive() (bool, error)
}

const retiredProbe int64 = 1 << 62

// retainedLiveness reserves one bit for retirement and the lower bits for
// in-flight queries. The handle owner waits at Close, never in the query.
type retainedLiveness struct {
	active  atomic.Int64
	drained chan struct{}
	probe   retainedProcessProbe
}

func newRetainedLiveness(pin binder) *retainedLiveness {
	probe, ok := pin.(retainedProcessProbe)
	if !ok {
		return nil
	}
	return &retainedLiveness{drained: make(chan struct{}), probe: probe}
}

func (l *retainedLiveness) borrow() bool {
	for active := l.active.Load(); active&retiredProbe == 0; active = l.active.Load() {
		if l.active.CompareAndSwap(active, active+1) {
			return true
		}
	}
	return false
}

func (l *retainedLiveness) alive() (bool, error) {
	if !l.borrow() {
		return false, net.ErrClosed
	}
	defer l.leave()
	alive, err := l.probe.retainedAlive()
	if l.active.Load()&retiredProbe != 0 {
		return false, net.ErrClosed
	}
	return alive, err
}

func (l *retainedLiveness) leave() {
	if l.active.Add(-1) == retiredProbe {
		close(l.drained)
	}
}

func (l *retainedLiveness) retire() {
	if l.active.Or(retiredProbe) != 0 {
		<-l.drained
	}
}
