//go:build windows

package identity

import (
	"time"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/creation"
)

func selfStartTime() (time.Time, error) { return processStartTime(windows.CurrentProcess()) }

func startTimeOf(pid int) (time.Time, error) { return processCreation(pid) }

// createdAfter reports whether a was created after b. The interrupt times
// of both creations decide when each process can still be opened and is the
// one its StartTime names; otherwise the creation FILETIMEs do.
func createdAfter(a, b Process) bool {
	ca, okA := creationOf(a)
	cb, okB := creationOf(b)
	if okA && okB {
		return ca.After(cb)
	}
	return a.StartTime.After(b.StartTime)
}

func creationOf(p Process) (creation.Time, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.PID))
	if err != nil {
		return creation.Time{}, false
	}
	defer windows.CloseHandle(h)
	c, err := creation.Of(h)
	if err != nil || !c.Wall.Equal(p.StartTime) {
		return creation.Time{}, false
	}
	return c, true
}
