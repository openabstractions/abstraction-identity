//go:build linux && go1.26

package identity

import (
	"errors"
	"fmt"
	"os"
)

// duplicateChildPidfd duplicates, close-on-exec, the pidfd the child's clone
// returned and its *os.Process holds.
func duplicateChildPidfd(process *os.Process) (int, error) {
	pidfd := -1
	var dupErr error
	err := process.WithHandle(func(handle uintptr) {
		pidfd, dupErr = duplicatePidfd(int(handle))
	})
	if errors.Is(err, os.ErrNoHandle) {
		return -1, fmt.Errorf("%w: the child has no pidfd from its clone (clone pidfd needs Linux 5.3)", ErrNoBinding)
	}
	if err != nil {
		return -1, fmt.Errorf("%w: the child's pidfd: %v", ErrPeerGone, err)
	}
	if dupErr != nil {
		return -1, fmt.Errorf("%w: duplicate the child's pidfd: %v", ErrNoBinding, dupErr)
	}
	return pidfd, nil
}
