//go:build linux

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/unix"
)

// The process-instance record keeps each process's first identification for
// the life of the process: the image path it was first captured at. A later
// connection from the same instance is captured at that path even after the
// file was renamed. The image digest is read from /proc/<pid>/exe, the file
// the process runs, while the record's pidfd keeps the pid from reuse.
//
// Each entry holds its own pidfd; pid and start time name the instance. One
// goroutine waits in epoll for the pidfds, which become readable at exit,
// and removes the entry. Past instanceLimit a connection is captured fresh
// and kept nowhere.
const instanceLimit = 1024

type instanceKey struct {
	pid     int
	started int64
}

type instance struct {
	pidfd int
	pid   int
	path  string

	hashed sync.Mutex
	sum    string
	size   int64
	key    string
}

var instances = struct {
	sync.Mutex
	byKey  map[instanceKey]*instance
	byFD   map[int]instanceKey
	epoll  int
	failed bool
}{byKey: map[instanceKey]*instance{}, byFD: map[int]instanceKey{}, epoll: -1}

// firstImage is the image path the process instance was first captured at,
// recording path on the instance's first capture. pidfd names the process
// and stays the caller's. ok is false when no record holds the instance.
func firstImage(pidfd, pid int, started int64, path string) (string, *instance, bool) {
	key := instanceKey{pid: pid, started: started}
	instances.Lock()
	defer instances.Unlock()
	if entry := instances.byKey[key]; entry != nil {
		return entry.path, entry, true
	}
	if instances.failed || len(instances.byKey) >= instanceLimit || !startInstanceWaiter() {
		return "", nil, false
	}
	held, err := unix.FcntlInt(uintptr(pidfd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return "", nil, false
	}
	event := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(held)}
	if err := unix.EpollCtl(instances.epoll, unix.EPOLL_CTL_ADD, held, &event); err != nil {
		//unchecked: best-effort release of a pidfd the record could not watch
		unix.Close(held)
		return "", nil, false
	}
	entry := &instance{pidfd: held, pid: pid, path: path}
	instances.byKey[key] = entry
	instances.byFD[held] = key
	return path, entry, true
}

// startInstanceWaiter starts the exit waiter once. It requires the lock.
func startInstanceWaiter() bool {
	if instances.epoll >= 0 {
		return true
	}
	fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		instances.failed = true
		return false
	}
	instances.epoll = fd
	go waitInstances(fd)
	return true
}

// waitInstances removes the entry of each recorded process that exits.
func waitInstances(epoll int) {
	events := make([]unix.EpollEvent, 32)
	for {
		n, err := unix.EpollWait(epoll, events, -1)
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
			fd := int(e.Fd)
			key, ok := instances.byFD[fd]
			if !ok {
				continue
			}
			delete(instances.byFD, fd)
			delete(instances.byKey, key)
			//unchecked: the pidfd leaves epoll when it closes
			unix.EpollCtl(epoll, unix.EPOLL_CTL_DEL, fd, nil)
			//unchecked: best-effort release of an exited process's pidfd
			unix.Close(fd)
		}
		instances.Unlock()
	}
}

// fileKey is the device and inode of the image the recorded process runs,
// read from /proc/<pid>/exe with its digest. A file mounted over the image
// path in another mount namespace has its own device and inode.
func (e *instance) fileKey() (string, bool) {
	if _, _, ok := e.digest(); !ok {
		return "", false
	}
	return e.key, e.key != ""
}

// digest is the SHA-256 and size of the image the recorded process runs,
// read once from /proc/<pid>/exe while the process is alive.

func (e *instance) digest() (string, int64, bool) {
	e.hashed.Lock()
	defer e.hashed.Unlock()
	if e.sum != "" {
		return e.sum, e.size, true
	}
	// A duplicate taken while the record holds the entry keeps naming the
	// process after the waiter closes the record's pidfd.
	instances.Lock()
	key, held := instances.byFD[e.pidfd]
	pidfd := -1
	if held && instances.byKey[key] == e {
		pidfd, _ = unix.FcntlInt(uintptr(e.pidfd), unix.F_DUPFD_CLOEXEC, 0)
	}
	instances.Unlock()
	if pidfd < 0 {
		return "", 0, false
	}
	//unchecked: best-effort release of a duplicate pidfd
	defer unix.Close(pidfd)
	f, err := os.Open("/proc/" + itoa(e.pid) + "/exe")
	if err != nil {
		return "", 0, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", 0, false
	}
	imageKey, err := fileid.FileKeyOf(f)
	if err != nil {
		return "", 0, false
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.NewSectionReader(f, 0, info.Size()))
	if err != nil || n != info.Size() {
		return "", 0, false
	}
	// The pid still names the recorded process only while it has not exited.
	if alive, err := pidfdAlive(pidfd, e.pid); err != nil || !alive {
		return "", 0, false
	}
	e.sum, e.size, e.key = hex.EncodeToString(sum.Sum(nil)), n, imageKey
	return e.sum, e.size, true
}
