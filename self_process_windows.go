//go:build windows

package identity

import (
	"time"

	"golang.org/x/sys/windows"
)

func selfStartTime() (time.Time, error) { return processStartTime(windows.CurrentProcess()) }

func startTimeOf(pid int) (time.Time, error) { return processCreation(pid) }
