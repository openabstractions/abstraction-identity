package identity

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// kqueueExit is a process's end held by a kqueue with the process's exit
// filter.
type kqueueExit int

// openProcessExit registers NOTE_EXIT for pid on a new kqueue.
func openProcessExit(pid int) (processExit, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, fmt.Errorf("identity: kqueue: %w", err)
	}
	change := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
	if _, err := unix.Kevent(kq, []unix.Kevent_t{change}, nil, nil); err != nil {
		_ = unix.Close(kq)
		if errors.Is(err, unix.ESRCH) {
			return nil, errProcessExitGone
		}
		return nil, fmt.Errorf("identity: kevent NOTE_EXIT for pid %d: %w", pid, err)
	}
	return kqueueExit(kq), nil
}

// wait adds cancel to the kqueue and waits for the process's exit or for
// cancel; an event that reports an error ends the wait with it.
func (e kqueueExit) wait(cancel *os.File) (bool, error) {
	read := unix.Kevent_t{Ident: uint64(cancel.Fd()), Filter: unix.EVFILT_READ, Flags: unix.EV_ADD}
	if _, err := unix.Kevent(int(e), []unix.Kevent_t{read}, nil, nil); err != nil {
		return false, err
	}
	events := make([]unix.Kevent_t, 2)
	for {
		n, err := unix.Kevent(int(e), nil, events, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, ev := range events[:n] {
			switch {
			case ev.Flags&unix.EV_ERROR != 0:
				return false, fmt.Errorf("identity: kevent error %d on filter %d", ev.Data, ev.Filter)
			case ev.Filter == unix.EVFILT_PROC && ev.Fflags&unix.NOTE_EXIT != 0:
				return true, nil
			case ev.Filter == unix.EVFILT_READ:
				return false, nil
			}
		}
	}
}

func (e kqueueExit) close() { _ = unix.Close(int(e)) }
