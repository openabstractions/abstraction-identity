//go:build linux && !go1.26

package identity

import (
	"fmt"
	"os"
)

// duplicateChildPidfd needs os.Process.WithHandle, which Go 1.26 adds.
func duplicateChildPidfd(*os.Process) (int, error) {
	return -1, fmt.Errorf("%w: reading the child's pidfd from its *os.Process needs a Go 1.26 build", ErrNoBinding)
}
