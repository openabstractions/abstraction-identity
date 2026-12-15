package identity

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// pidfdExit is a process's end held by a pidfd.
type pidfdExit int

// openProcessExit opens a pidfd for pid.
func openProcessExit(pid int) (processExit, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	switch {
	case errors.Is(err, unix.ESRCH):
		return nil, errProcessExitGone
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL):
		return nil, fmt.Errorf("%w: pidfd_open needs Linux 5.3: %v", ErrNoBinding, err)
	case err != nil:
		return nil, fmt.Errorf("identity: pidfd_open(%d): %w", pid, err)
	}
	return pidfdExit(fd), nil
}

// wait polls the pidfd and cancel.
func (e pidfdExit) wait(cancel *os.File) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(e), Events: unix.POLLIN}, {Fd: int32(cancel.Fd()), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			return true, nil
		}
		if fds[1].Revents != 0 {
			return false, nil
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return false, fmt.Errorf("identity: pidfd poll events %#x", fds[0].Revents)
		}
	}
}

func (e pidfdExit) close() { _ = unix.Close(int(e)) }
