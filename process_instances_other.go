//go:build !windows

package identity

import (
	"context"
	"fmt"
	"runtime"
)

// processInstancesOfImage cannot list processes on this platform yet: the
// answer is "not known", never an empty list.
func processInstancesOfImage(context.Context, string, string) ([]Process, error) {
	return nil, fmt.Errorf("%w: listing the processes of an image on %s", ErrNoBinding, runtime.GOOS)
}

// watchProcessInstanceEnd cannot watch a process on this platform yet.
func watchProcessInstanceEnd(context.Context, Process) (<-chan struct{}, error) {
	return nil, fmt.Errorf("%w: watching a process's end on %s", ErrNoBinding, runtime.GOOS)
}
