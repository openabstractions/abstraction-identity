//go:build linux

package trustedpath

import (
	"errors"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// machineMount accepts the mount that holds fd when its owner fields are
// the machine's: the mount is not nosuid, and uid 0 in this process's user
// namespace is the machine's root. A mount an ordinary user makes (FUSE
// through fusermount, removable media, a user fstab entry) is always nosuid,
// and its server or medium chooses the owner it reports.
func machineMount(fd int) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if int64(fs.Flags)&unix.ST_NOSUID != 0 {
		return errors.New("is on a nosuid mount, whose owners a user may choose")
	}
	if !initialUserNamespace() {
		return errors.New("is read in a user namespace whose uid 0 is not the machine's root")
	}
	return nil
}

// initialUserNamespace reports whether this process maps every uid to
// itself, as the machine's first user namespace does.
var initialUserNamespace = sync.OnceValue(func() bool {
	mapping, err := os.ReadFile("/proc/self/uid_map")
	return err == nil && strings.Join(strings.Fields(string(mapping)), " ") == "0 0 4294967295"
})
