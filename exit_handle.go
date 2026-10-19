package identity

import "net"

type exitHandleRetainer interface {
	duplicateExitHandle() (uintptr, func() error, error)
}

// DuplicateExitHandle hands an OS wait source an independently owned handle
// to this retained process occurrence. The recipient owns release and must
// call it once after the wait ends. A nil release and nil error indicate no
// held exit mechanism. The duplicate carries no new identity evidence.
func (b *Binding) DuplicateExitHandle() (handle uintptr, release func() error, err error) {
	if b == nil {
		return 0, nil, nil
	}
	r, ok := b.inner.(exitHandleRetainer)
	if !ok {
		return 0, nil, nil
	}
	return r.duplicateExitHandle()
}

func (b *bindingState) duplicateExitHandle() (uintptr, func() error, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return 0, nil, net.ErrClosed
	}
	r, ok := b.inner.(exitHandleRetainer)
	if !ok {
		return 0, nil, nil
	}
	return r.duplicateExitHandle()
}

func (b sharedBinder) duplicateExitHandle() (uintptr, func() error, error) {
	r, ok := b.binder.(exitHandleRetainer)
	if !ok {
		return 0, nil, nil
	}
	return r.duplicateExitHandle()
}
