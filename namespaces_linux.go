//go:build linux

package identity

import "golang.org/x/sys/unix"

// SelfNamespaces are the calling process's user and mount namespaces, read the way a binding reads a peer's.
func SelfNamespaces() (ProcessNamespaces, error) { return readProcessNamespaces(0) }

// readProcessNamespaces reads the user and mount namespaces of process pid
// by device and inode. pid 0 names the calling process.
func readProcessNamespaces(pid int) (ProcessNamespaces, error) {
	dir := "/proc/self/ns/"
	if pid != 0 {
		dir = "/proc/" + itoa(pid) + "/ns/"
	}
	var out ProcessNamespaces
	for _, n := range []struct {
		name string
		to   *NamespaceID
	}{{"user", &out.User}, {"mnt", &out.Mount}} {
		var st unix.Stat_t
		if err := unix.Stat(dir+n.name, &st); err != nil {
			return ProcessNamespaces{}, err
		}
		*n.to = NamespaceID{Dev: uint64(st.Dev), Ino: st.Ino}
	}
	return out, nil
}
