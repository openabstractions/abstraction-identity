//go:build linux

package identity

import "golang.org/x/sys/unix"

// hideSelf turns off this process's inspection by other same-uid processes:
// /proc/<pid> becomes root-owned and /proc/<pid>/exe and /proc/<pid>/fd stop
// answering.
func hideSelf() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
