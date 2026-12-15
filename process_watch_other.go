//go:build !windows && !linux && !darwin

package identity

import (
	"fmt"
	"runtime"
)

// openProcessExit cannot watch a process on this platform.
func openProcessExit(int) (processExit, error) {
	return nil, fmt.Errorf("%w: watching a process's end on %s", ErrNoBinding, runtime.GOOS)
}
