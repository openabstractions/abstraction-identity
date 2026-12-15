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
