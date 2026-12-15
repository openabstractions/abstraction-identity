//go:build darwin

package trustedpath

import (
	"errors"

	"golang.org/x/sys/unix"
)

// machineMount accepts the mount that holds fd when its owner fields are
// the machine's: the mount is not nosuid. The kernel makes each mount a
// user without root makes nosuid, and that mount's server or medium
// chooses the owners it reports.
func machineMount(fd int) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if fs.Flags&unix.MNT_NOSUID != 0 {
		return errors.New("is on a nosuid mount, whose owners a user may choose")
	}
	return nil
}
