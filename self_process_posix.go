//go:build linux || darwin

package identity

import (
	"os"
	"time"
)

func selfStartTime() (time.Time, error) { return processStartTime(os.Getpid()) }

func startTimeOf(pid int) (time.Time, error) { return processStartTime(pid) }
