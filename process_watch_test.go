//go:build windows || linux || darwin

package identity

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// waitStdinEnv, when set, makes this test binary read its standard input to
// the end and exit. See TestMain.
const waitStdinEnv = "IDENTITY_TEST_WAIT_STDIN"

// startStdinChild starts this test binary as a child that ends when its
// standard input closes, and names its process instance.
func startStdinChild(t *testing.T) (Process, *exec.Cmd, io.WriteCloser) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(os.Environ(), waitStdinEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = cmd.Wait()
	})
	p, err := ProcessInstance(cmd.Process)
	if err != nil {
		t.Fatal(err)
	}
	return p, cmd, in
}

// The watch of a running process's end fires at its exit and not before;
// the watch of a pid read with another start time is refused as gone.
func TestWatchProcessInstanceEndOfAChild(t *testing.T) {
	ctx, cancel := testContext(t)
	defer cancel()
	p, _, in := startStdinChild(t)
	other := p
	other.StartTime, other.Generation = p.StartTime.Add(-time.Second), 0
	if _, err := WatchProcessInstanceEnd(ctx, other); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("a pid with another start time: %v", err)
	}
	ended, err := WatchProcessInstanceEnd(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
		t.Fatal("the watch fired while the process runs")
	default:
	}
	_ = in.Close()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("the watch did not fire at the process's exit")
	}
}

// A child that has exited and that its parent has not collected yet no
// longer runs: its id still names it, with its times, until the parent's
// wait.
func TestExitedChildNotYetCollectedHasEnded(t *testing.T) {
	ctx, cancel := testContext(t)
	defer cancel()
	p, _, in := startStdinChild(t)
	if !ProcessInstanceRunning(p) {
		t.Fatal("the running child reads as ended")
	}
	ended, err := WatchProcessInstanceEnd(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	_ = in.Close()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("the watch did not fire at the child's exit")
	}
	if ProcessInstanceRunning(p) {
		t.Fatal("a child that exited and was not collected still reads as running")
	}
}
