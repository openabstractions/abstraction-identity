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
