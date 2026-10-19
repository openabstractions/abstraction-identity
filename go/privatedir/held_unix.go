//go:build unix

package privatedir

import (
	"fmt"
	"os"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/unix"
)

func checkHeldParent(parent fileid.Handle) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(parent.File().Fd()), &st); err != nil {
		return &os.PathError{Op: "stat held parent", Path: parent.FileID().Path(), Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return sharedRefusal(parent, "it is not a folder")
	}
	if euid := os.Geteuid(); int(st.Uid) != euid && st.Uid != 0 {
		return sharedRefusal(parent, fmt.Sprintf("it is owned by uid %d, neither %d nor root", st.Uid, euid))
	}
	if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
		return sharedRefusal(parent, fmt.Sprintf("group or others may write it (mode %#o) and it is not sticky", st.Mode&0o7777))
	}
	if err := extendedACL(int(parent.File().Fd())); err != nil {
		return sharedRefusal(parent, err.Error())
	}
	return nil
}

// checkOwnNamespace is nil on Linux and macOS: CAS-STICKY-LEAF governs.
func checkOwnNamespace(fileid.Handle) error { return nil }
