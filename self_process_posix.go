//go:build linux || darwin

package identity

import (
	"os"
	"time"
)

func selfStartTime() (time.Time, error) { return processStartTime(os.Getpid()) }

func startTimeOf(pid int) (time.Time, error) { return processStartTime(pid) }

// createdAfter reports whether a was created after b.
func createdAfter(a, b Process) bool { return a.StartTime.After(b.StartTime) }
