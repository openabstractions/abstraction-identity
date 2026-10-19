package fileid

import (
	"golang.org/x/sys/unix"
)

// programFileKey is the device and inode of path when no component of path
// is a symbolic link: open with O_NOFOLLOW_ANY, then fstat the descriptor.
// A path that holds a link has no key, and the subject compares by name.
// O_NONBLOCK keeps a path that names a pipe from blocking the open.
func programFileKey(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW_ANY, 0)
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
