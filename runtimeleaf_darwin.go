//go:build darwin

package identity

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// watchParent registers kqueue NOTE_EXIT on the parent and exits this
// process when it fires.
func watchParent(pid int) error {
	kq, err := unix.Kqueue()
	if err != nil {
		return fmt.Errorf("kqueue: %w", err)
	}
	change := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
	if _, err := unix.Kevent(kq, []unix.Kevent_t{change}, nil, nil); err != nil {
		//unchecked: the registration failure is the error returned
		unix.Close(kq)
		return fmt.Errorf("kqueue NOTE_EXIT on pid %d: %w", pid, err)
	}
	if os.Getppid() != pid {
		//unchecked: the refusal is the error returned
		unix.Close(kq)
		return fmt.Errorf("the parent, pid %d, exited before this process could watch it", pid)
	}
	go func() {
		events := make([]unix.Kevent_t, 1)
		for {
			n, err := unix.Kevent(kq, nil, events, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil || n > 0 {
				os.Exit(1)
			}
		}
	}()
	return nil
}
