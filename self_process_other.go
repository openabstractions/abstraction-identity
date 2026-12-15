//go:build !windows && !linux && !darwin

package identity

import (
	"errors"
	"time"
)

func selfStartTime() (time.Time, error) {
	return time.Time{}, errors.New("identity: this platform reports no process creation time")
}

func startTimeOf(int) (time.Time, error) {
	return time.Time{}, errors.New("identity: this platform reports no process creation time")
}

// createdAfter reports whether a was created after b.
func createdAfter(a, b Process) bool { return a.StartTime.After(b.StartTime) }
