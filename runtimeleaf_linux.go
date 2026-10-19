//go:build linux

package identity

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// watchParent asks the kernel to end this process when its parent exits
// (PR_SET_PDEATHSIG), then confirms the parent had not already exited.
// The signal fires when the parent's OS thread that started this process
// exits. The runtime ends no OS thread on Linux: no goroutine returns while
// locked to its thread, and no Linux path calls runtime.LockOSThread
// (ruling 2026-12-05, provider runtime leaf, 4.3).
func watchParent(pid int) error {
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_PDEATHSIG: %w", err)
	}
	if os.Getppid() != pid {
		return fmt.Errorf("the parent, pid %d, exited before this process could watch it", pid)
	}
	return nil
}
