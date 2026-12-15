//go:build !windows

package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// processExit is one process's end, held open by the system: a pidfd on
// Linux, a kqueue with the process's exit filter on macOS. wait blocks until
// the process ends, which it reports as true, or until cancel can be read.
type processExit interface {
	wait(cancel *os.File) (bool, error)
	close()
}

// errProcessExitGone is openProcessExit's answer for an id that names no
// process.
var errProcessExitGone = errors.New("identity: the process id names no process")

// watchProcessInstanceEnd holds the end of the process p's id names, then
// reads that id's instance again: a process that was replaced under the id
// before the hold is refused as gone, and the hold is bound to the instance
// that was admitted. A second reading that fails is a watch that cannot be
// made, as on Windows.
func watchProcessInstanceEnd(ctx context.Context, p Process) (<-chan struct{}, <-chan error, error) {
	if p.PID <= 0 || p.StartTime.IsZero() && p.Generation == 0 {
		return nil, nil, fmt.Errorf("identity: process instance pid %d has no creation time", p.PID)
	}
	exit, err := openProcessExit(p.PID)
	if errors.Is(err, errProcessExitGone) {
		return nil, nil, fmt.Errorf("%w: pid %d runs no process", ErrPeerGone, p.PID)
	}
	if err != nil {
		return nil, nil, err
	}
	observed, err := processInstance(p.PID)
	if err != nil {
		exit.close()
		return nil, nil, fmt.Errorf("identity: pid %d could not be read again for its watch: %w", p.PID, err)
	}
	if err := SameProcessInstance(observed, p); err != nil {
		exit.close()
		return nil, nil, fmt.Errorf("%w: pid %d names another process than the one watched: %v", ErrPeerGone, p.PID, err)
	}
	cancel, signal, err := os.Pipe()
	if err != nil {
		exit.close()
		return nil, nil, err
	}
	release := context.AfterFunc(ctx, func() { _ = signal.Close() })
	ended := make(chan struct{})
	failed := make(chan error, 1)
	go func() {
		defer exit.close()
		defer cancel.Close()
		defer func() {
			if release() {
				_ = signal.Close()
			}
		}()
		exited, err := exit.wait(cancel)
		switch {
		case err != nil:
			failed <- fmt.Errorf("identity: the watch of pid %d failed: %w", p.PID, err)
		case exited:
			close(ended)
		}
	}()
	return ended, failed, nil
}
