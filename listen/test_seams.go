package listen

// HoldMemoryPressure reports memory pressure to this process's receivers
// until end is called. Service tests use it to run their hosts under
// pressure.
func HoldMemoryPressure() (end func()) {
	setMemoryPressure(true)
	return func() { setMemoryPressure(false) }
}

// LimitCallerRoom gives each caller room for waits charged calls, held
// connections and open channels until restore is called. Service tests use
// it to fill one caller's request bytes.
func LimitCallerRoom(waits int) (restore func()) {
	had := heldBytes
	heldBytes = newHeldAccount(int64(waits) * waitCharge)
	return func() { heldBytes = had }
}

// HeldMost reports the most declared waits and the most connections any one
// caller holds, in charges. Service tests use it to check each count's bound
// under memory pressure.
func HeldMost() (waits, connections int) {
	a := heldBytes
	a.mu.Lock()
	defer a.mu.Unlock()
	for c, n := range a.callers {
		w := a.waits[c]
		waits = max(waits, int(w/waitCharge))
		connections = max(connections, int((n-w)/waitCharge))
	}
	return waits, connections
}
