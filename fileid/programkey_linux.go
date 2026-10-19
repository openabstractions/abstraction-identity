package fileid

import (
	"golang.org/x/sys/unix"
)

// programFileKey is the device and inode of path when no component of path
// is a symbolic link: openat2 with RESOLVE_NO_SYMLINKS, then fstat the
// descriptor. A path that holds a link, or a kernel without openat2, gives
// no key, and the subject compares by name.
// O_PATH opens no file, so a path that names a pipe cannot block here.
func programFileKey(path string) (string, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	return deviceInodeKey(uint64(st.Dev), uint64(st.Ino)), nil
}
