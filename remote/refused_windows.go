package remote

import (
	"errors"

	"golang.org/x/sys/windows"
)

// connectionRefused reports a TCP connect that the listener's system refused.
func connectionRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
