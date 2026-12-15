//go:build !windows

package remote

import (
	"errors"
	"syscall"
)

// connectionRefused reports a TCP connect that the listener's system refused.
func connectionRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
