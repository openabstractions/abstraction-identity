//go:build darwin

package identity

import (
	"sync"

	"golang.org/x/sys/unix"
)

// The process-instance record keeps each process's first identification for
// the life of the process: the image path it was first captured at. A later
// connection from the same instance is captured at that path even after the
// file was renamed. pid and pidversion name the instance; a later process
// given the same pid has another pidversion. One goroutine waits in kqueue
// for NOTE_EXIT of each recorded pid and removes its entries. Past
// instanceLimit a connection is captured fresh and kept nowhere.
const instanceLimit = 1024

type instanceKey struct {
	pid     int
	version int
}

var instances = struct {
	sync.Mutex
	byKey  map[instanceKey]string
	kq     int
	failed bool
}{byKey: map[instanceKey]string{}, kq: -1}

// firstImage is the image path the process instance was first captured at,
// recording path on the instance's first capture. ok is false when no record
// holds the instance.
func firstImage(pid, version int, path string) (string, bool) {
	key := instanceKey{pid: pid, version: version}
	instances.Lock()
	defer instances.Unlock()
	if first, ok := instances.byKey[key]; ok {
		return first, true
	}
	if instances.failed || len(instances.byKey) >= instanceLimit || !startInstanceWaiter() {
		return "", false
	}
	change := unix.Kevent_t{}
	unix.SetKevent(&change, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	change.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(instances.kq, []unix.Kevent_t{change}, nil, nil); err != nil {
		return "", false
	}
	instances.byKey[key] = path
	return path, true
}

// startInstanceWaiter starts the exit waiter once. It requires the lock.
func startInstanceWaiter() bool {
	if instances.kq >= 0 {
		return true
	}
	kq, err := unix.Kqueue()
	if err != nil {
		instances.failed = true
		return false
	}
	unix.CloseOnExec(kq)
	instances.kq = kq
	go waitInstances(kq)
	return true
}

// waitInstances removes the entries of each recorded pid that exits.
func waitInstances(kq int) {
	events := make([]unix.Kevent_t, 32)
	for {
		n, err := unix.Kevent(kq, nil, events, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			instances.Lock()
			instances.failed = true
			instances.Unlock()
			return
		}
		instances.Lock()
		for _, e := range events[:n] {
			pid := int(e.Ident)
			for key := range instances.byKey {
				if key.pid == pid {
					delete(instances.byKey, key)
				}
			}
		}
		instances.Unlock()
	}
}
