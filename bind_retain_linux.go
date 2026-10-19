package identity

import "golang.org/x/sys/unix"

func retainLinuxProcess(fd, pid int, exe string, image *linuxUnixImage) (binder, error) {
	duplicate, err := duplicatePidfd(fd)
	if err != nil {
		return nil, err
	}
	return &linuxBinding{pidfd: duplicate, pid: pid, exe: exe, image: image, retained: true}, nil
}

func duplicatePidfd(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

func (b *linuxBinding) duplicateExitHandle() (uintptr, func() error, error) {
	if !b.retained {
		return 0, nil, nil
	}
	fd, err := duplicatePidfd(b.pidfd)
	if err != nil {
		return 0, nil, err
	}
	return uintptr(fd), func() error { return unix.Close(fd) }, nil
}

func (b *linuxBinding) retainProcess() (binder, error) {
	return retainLinuxProcess(b.pidfd, b.pid, b.exe, b.image)
}

func (b *loopbackLinuxBinding) retainProcess() (binder, error) {
	return retainLinuxProcess(b.pidfd, b.pid, b.exe, nil)
}

func (b *linuxBinding) retainedAlive() (bool, error) {
	if !b.retained || b.pidfd < 0 {
		return false, ErrNoBinding
	}
	exited, err := pollPidfdExit(b.pidfd)
	return !exited && err == nil, err
}
