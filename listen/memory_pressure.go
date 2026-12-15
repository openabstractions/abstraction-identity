package listen

import (
	"sync"
	"sync/atomic"
)

// memoryPressure is true while the machine reports low memory. A whole
// request then waits in its host's line before dispatch, and no place is
// granted until the pressure ends. The OS reports it through an event; no
// ticker reads memory. A system with no such event never reports pressure.
var memoryPressure atomic.Bool

var watchPressure sync.Once

var pressureIgnored atomic.Bool

// pressureSource is true once the OS watch follows a memory pressure event.
var pressureSource atomic.Bool

// pressureReported reports whether this process admits calls by OS memory
// pressure. Where it does not, each caller's waits without a place are
// capped at CallerShare instead.
func pressureReported() bool {
	underPressure()
	return pressureSource.Load() && !pressureIgnored.Load()
}

// IgnoreMemoryPressure makes this process admit calls by places alone. A
// process whose memory another ledger accounts for, such as a model host
// whose engine memory the resource service holds, calls it before serving.
func IgnoreMemoryPressure() {
	pressureIgnored.Store(true)
	setMemoryPressure(false)
}

// underPressure starts the OS watch on first use and reports the pressure.
func underPressure() bool {
	if pressureIgnored.Load() {
		return false
	}
	watchPressure.Do(func() { pressureSource.Store(watchMemoryPressure(setMemoryPressure)) })
	return memoryPressure.Load()
}

// setMemoryPressure records a change, and when the pressure ends gives the
// free places of every line to their waiters.
func setMemoryPressure(on bool) {
	on = on && !pressureIgnored.Load()
	if memoryPressure.Swap(on) == on || on {
		return
	}
	admissionLines.Range(func(a, v any) bool {
		l := v.(*placeLine)
		l.mu.Lock()
		l.grantLocked(a.(CallAdmission))
		l.mu.Unlock()
		return true
	})
}
