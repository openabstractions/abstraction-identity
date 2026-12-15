//go:build !windows

package identity

import (
	"os"

	"golang.org/x/sys/unix"
)

// openDetachedSignature opens path for reading without following a final link,
// and without waiting on a named pipe or device that has no writer: the open
// is non-blocking, and readSignatureFile reads only a regular file.
func openDetachedSignature(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
