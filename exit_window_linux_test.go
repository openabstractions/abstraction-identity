package identity

import (
	"errors"
	"net/netip"
	"os"
	"testing"
)

// windowReads answers each call with the next value of seq, and the last
// value for every later call.
func windowReads(seq ...bool) func() (bool, error) {
	n := 0
	return func() (bool, error) {
		v := seq[min(n, len(seq)-1)]
		n++
		return v, nil
	}
}

// exitWindow is a loopback binding whose pinned process loses its image,
// then finishes exiting and is reaped before its thread flags are read. The
// socket table reads held for the first held reads, then orphaned.
func exitWindow(t *testing.T, held int, exited func() (bool, error)) *loopbackLinuxBinding {
	t.Helper()
	const pid, inode = 4242, 183913
	fakeThreads(t, pid, nil) // reaped: no task list remains
	reads := 0
	return &loopbackLinuxBinding{
		pid: pid, inode: inode, pidfd: -1, exe: "/usr/bin/closer",
		table: func(_, _ netip.AddrPort) (tcpRow, bool, error) {
			reads++
			if reads <= held {
				return tcpRow{established: true, inode: inode}, true, nil
			}
			return tcpRow{}, false, nil
		},
		scan:   func(uint64, int) ([]int, error) { return []int{pid}, nil },
		image:  func(int) (string, bool, error) { return "", false, os.ErrNotExist },
		pinned: windowReads(true, false),
		exited: exited,
	}
}

// TestRecheckPeerReapedBeforeItsFlagsIsAClose: the image read fails while the
// pidfd reads alive and the socket is held; the process is then reaped before
// its thread flags are read. The pidfd reads exited and the table shows the
// socket closed: an honest close.
func TestRecheckPeerReapedBeforeItsFlagsIsAClose(t *testing.T) {
	if err := exitWindow(t, 2, windowReads(true)).recheck(); err != nil {
		t.Fatalf("a peer reaped after its image read answered %v; want its close", err)
	}
}

// TestRecheckPeerReapedWithItsSocketHeldIsMoved: the same window, with the
// socket still held after the pinned process exited.
func TestRecheckPeerReapedWithItsSocketHeldIsMoved(t *testing.T) {
	if err := exitWindow(t, 99, windowReads(true)).recheck(); !errors.Is(err, ErrPeerMoved) {
		t.Fatalf("a socket held after its pinned process exited answered %v; want ErrPeerMoved", err)
	}
}

// TestRecheckExitWindowFailedReadsAreNoBinding: a pidfd that cannot be polled,
// or one that shows the process running, keeps the refusal.
func TestRecheckExitWindowFailedReadsAreNoBinding(t *testing.T) {
	t.Run("pidfd unreadable", func(t *testing.T) {
		b := exitWindow(t, 2, func() (bool, error) { return false, errors.New("poll: bad descriptor") })
		if err := b.recheck(); !errors.Is(err, ErrNoBinding) {
			t.Fatalf("recheck = %v; want ErrNoBinding", err)
		}
	})
	t.Run("still running", func(t *testing.T) {
		b := exitWindow(t, 2, windowReads(false))
		b.pinned = windowReads(true)
		if err := b.recheck(); !errors.Is(err, ErrNoBinding) {
			t.Fatalf("recheck = %v; want ErrNoBinding", err)
		}
	})
}

// TestUnixRecheckPeerReapedBeforeItsFlagsIsGone: an AF_UNIX peer loses its
// image, then is reaped before its thread flags are read. The pidfd read
// after them answers it gone.
func TestUnixRecheckPeerReapedBeforeItsFlagsIsGone(t *testing.T) {
	fakeThreads(t, 4242, nil)
	b := &linuxBinding{
		pid: 4242, pidfd: -1, exe: "/usr/bin/closer",
		exeOf:  func(int) (string, bool, error) { return "", false, os.ErrNotExist },
		pinned: windowReads(true, true, false),
	}
	if err := b.recheck(); !errors.Is(err, ErrPeerGone) || errors.Is(err, ErrNoBinding) {
		t.Fatalf("recheck = %v; want ErrPeerGone", err)
	}
	b.pinned = windowReads(true)
	if err := b.recheck(); !errors.Is(err, ErrNoBinding) {
		t.Fatalf("a running peer without an image answered %v; want ErrNoBinding", err)
	}
}

// TestUnixRecheckRetainedPinReapedBeforeItsFlagsKeepsItsCapture: a pin taken
// with RetainProcess whose process is reaped before its thread flags are read
// answers with its historical capture, as for any exited process.
func TestUnixRecheckRetainedPinReapedBeforeItsFlagsKeepsItsCapture(t *testing.T) {
	fakeThreads(t, 4242, nil)
	b := &linuxBinding{
		pid: 4242, pidfd: -1, exe: "/usr/bin/closer", retained: true,
		exeOf:  func(int) (string, bool, error) { return "", false, os.ErrNotExist },
		pinned: windowReads(true, true, false),
	}
	if err := b.recheck(); err != nil {
		t.Fatalf("recheck = %v; want the retained capture", err)
	}
}

// TestRecheckExitWindowUnreadTableIsNoBinding: the pidfd reads the process
// exited, and the socket table read that follows fails: the recheck refuses.
func TestRecheckExitWindowUnreadTableIsNoBinding(t *testing.T) {
	b := exitWindow(t, 2, windowReads(true))
	held := b.table
	reads := 0
	b.table = func(c, s netip.AddrPort) (tcpRow, bool, error) {
		if reads++; reads > 2 {
			return tcpRow{}, false, errors.New("read /proc/net/tcp: input/output error")
		}
		return held(c, s)
	}
	if err := b.recheck(); !errors.Is(err, ErrNoBinding) {
		t.Fatalf("recheck = %v; want ErrNoBinding", err)
	}
}
