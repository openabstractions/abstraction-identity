package identity

import "golang.org/x/sys/unix"

// zombieState is SZOMB of <sys/proc.h>: a process that has exited and that
// its parent has not collected.
const zombieState = 5

// processEnded reports whether pid names a process that has exited and that
// its parent has not collected.
func processEnded(pid int) bool {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && info.Proc.P_stat == zombieState
}
