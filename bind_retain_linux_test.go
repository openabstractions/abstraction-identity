package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRetainProcessLinuxKeepsExecGuardAfterConnectionClose(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skip(why)
	}
	victim, err := filepath.EvalSymlinks("/bin/cat")
	if err != nil {
		t.Skip(err)
	}
	l, path := listenUnix(t)
	a := startAttacker(t, execDriftEnv, path, os.Stderr)
	conn, at := acceptOnly(t, l)
	b := bindOrFail(t, conn, at)
	pin, err := b.RetainProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	b.Close()
	conn.Close()
	if _, err = pin.Peer(); err != nil {
		t.Fatal(err)
	}
	a.release(t)
	waitForExe(t, a.pid(), victim)
	if _, err = pin.Peer(); !errors.Is(err, ErrPeerMoved) {
		t.Fatalf("exec contradiction: %v", err)
	}
	if _, err = pin.RetainProcess(); !errors.Is(err, ErrPeerMoved) {
		t.Fatalf("retain moved process: %v", err)
	}
}

func TestLinuxUnixExitRetainsOnlyTheIndependentHistoricalCapture(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skip(why)
	}
	l, path := listenUnix(t)
	client := startHeldChildClient(t, path, "fixture")
	conn, at := acceptOnly(t, l)
	binding := bindOrFail(t, conn, at)
	pin, err := binding.RetainProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	if err := client.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	// The pidfd becomes readable on exit, while the unreaped child still
	// has a pid. Do not reap it before checking the binding.
	held := binding.inner.(*bindingState).inner.(*linuxBinding)
	const exitBudgetMillis = 5000 // allow the disposable child to settle in the kernel
	poll := []unix.PollFd{{Fd: int32(held.pidfd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(poll, exitBudgetMillis)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
			t.Fatalf("the pinned child did not signal exit: %v, %v", poll[0].Revents, err)
		}
		break
	}
	if _, err := binding.Peer(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("connection recheck against an exited, unreaped peer: %v", err)
	}
	if peer, err := pin.Peer(); err != nil || peer != binding.Captured() {
		t.Fatalf("independent historical capture: %v, %v", peer, err)
	}
	if live, err := pin.Alive(); live || err != nil {
		t.Fatalf("independent pin still reads alive: %t, %v", live, err)
	}
	_ = client.Wait() // the fixture deliberately killed this child
	if _, err := binding.Peer(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("connection recheck after reap: %v", err)
	}
	if _, release, err := binding.DuplicateExitHandle(); release != nil || err != nil {
		t.Fatal("an independently held process was required")
	}
	handle, release, err := pin.Shared().DuplicateExitHandle()
	if err != nil || release == nil {
		t.Fatalf("duplicating the retained pidfd: %v", err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	exited, err := pollPidfdExit(int(handle))
	if !exited || err != nil {
		t.Fatalf("duplicate lost its exit after owner close: %v, %v", exited, err)
	}
}
