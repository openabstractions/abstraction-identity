//go:build linux

package identity

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startSuccessor starts a running process with an image other than the test
// binary, to take a reaped peer's pid number the way pid reuse would.
func startSuccessor(t *testing.T) (*exec.Cmd, string) {
	t.Helper()
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("no sleep to stand in as the successor: %v", err)
	}
	exe, err := filepath.EvalSymlinks(sleepPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sleepPath, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	waitForExe(t, cmd.Process.Pid, exe)
	return cmd, exe
}

// giveNumberToSuccessor makes procPID reap the peer, if it still runs, and
// answer with the successor's number: the reads after the pin check land on
// another process, as they would once the kernel reused the reaped peer's pid.
func giveNumberToSuccessor(t *testing.T, peer, successor *exec.Cmd) {
	t.Helper()
	saved := procPID
	t.Cleanup(func() { procPID = saved })
	procPID = func(pid int) int {
		if pid != peer.Process.Pid {
			t.Errorf("/proc is read by pid %d; the peer is %d", pid, peer.Process.Pid)
			return pid
		}
		peer.Process.Kill()
		peer.Wait()
		return successor.Process.Pid
	}
}

// A pid number is freed when its process is reaped, whatever pidfd still
// names that process. The peer connects and passes the pin check; then, before
// the /proc reads, it is killed and reaped, and its number is given to another
// running process. The pidfd checked after the reads names a reaped process,
// so nothing they returned is reported, and Bind refuses with ErrPeerGone.
func TestUnixReadsAreCheckedThroughThePidfdAfterwards(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skipf("this kernel has no SO_PEERPIDFD: %s", why)
	}
	successor, successorExe := startSuccessor(t)

	t.Run("Of reports nothing read from the reused number", func(t *testing.T) {
		l, path := listenUnix(t)
		peer := startHeldChildClient(t, path, "x")
		c, at, _ := acceptAndRead(t, l)
		giveNumberToSuccessor(t, peer, successor)
		p := identify(t, c, at)

		if p.Path.Known() {
			got, proof := p.Path.Get()
			t.Errorf("path = %q at %s; it was read from pid %d after the peer was reaped and the number given to %s", got, proof, peer.Process.Pid, successorExe)
		}
		if !strings.Contains(p.Path.Why(), "exited") {
			t.Errorf("path why = %q, want it to say the peer exited", p.Path.Why())
		}
		if p.Package.Known() || p.Sandbox.Known() {
			t.Errorf("package = %v, sandbox = %v; both were read from the reused number", p.Package, p.Sandbox)
		}
		proc, err := p.Process.AtLeast(ProofKernel)
		if err != nil {
			t.Fatalf("process: the pid is a fact about the connection: %v", err)
		}
		if proc.PID != peer.Process.Pid {
			t.Errorf("pid = %d, want the peer's %d", proc.PID, peer.Process.Pid)
		}
		if !proc.StartTime.IsZero() {
			t.Errorf("start time = %s; it was read from the reused number", proc.StartTime)
		}
	})

	t.Run("Of reads no start time for a peer reaped before the pin", func(t *testing.T) {
		l, path := listenUnix(t)
		peer := startChildClient(t, path, "bye", false)
		c, at, _ := acceptAndRead(t, l)
		if err := peer.Wait(); err != nil {
			t.Fatalf("child: %v", err)
		}
		saved := procPID
		t.Cleanup(func() { procPID = saved })
		procPID = func(int) int { return successor.Process.Pid }
		p := identify(t, c, at)

		proc, err := p.Process.AtLeast(ProofKernel)
		if err != nil {
			t.Fatalf("process: the pid is a fact about the connection: %v", err)
		}
		if !proc.StartTime.IsZero() || proc.Recycled {
			t.Errorf("start time = %s, recycled = %v; the peer was reaped, so the number may name %s", proc.StartTime, proc.Recycled, successorExe)
		}
		if p.Path.Known() {
			got, _ := p.Path.Get()
			t.Errorf("path = %q for a reaped peer", got)
		}
	})

	t.Run("Bind refuses with ErrPeerGone", func(t *testing.T) {
		l, path := listenUnix(t)
		peer := startHeldChildClient(t, path, "x")
		c, at := acceptOnly(t, l)
		giveNumberToSuccessor(t, peer, successor)
		b, err := BindConn(c, &Options{ConnectedAt: at})
		if err == nil {
			got, proof := b.Captured().Path.Get()
			b.Close()
			t.Fatalf("Bind captured path %q at %s from pid %d after the peer was reaped; want ErrPeerGone", got, proof, peer.Process.Pid)
		}
		if !errors.Is(err, ErrPeerGone) || !strings.Contains(err.Error(), "exited while it was being bound") {
			t.Fatalf("Bind refused with %v; want ErrPeerGone from the check after the reads", err)
		}
		t.Logf("Bind refuses: %v", err)
	})
}

// The loopback binding pins the holder the descriptor scan finds and then
// reads its image path, start time, group and sandbox by number. The holder
// is reaped before those reads and its number given to another process. Its
// socket is closed, so the recheck answers as for a closed connection; the
// pidfd checked after the reads names a reaped process, and the bind refuses
// with ErrPeerGone.
func TestLoopbackBindChecksThePidfdAfterTheReads(t *testing.T) {
	if ok, why := pidfdOpenSupport(); !ok {
		t.Skipf("this kernel cannot bind a loopback peer: %s", why)
	}
	successor, successorExe := startSuccessor(t)
	l := listenLoopback(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	peer := exec.Command(exe)
	peer.Env = append(os.Environ(), loopbackDialEnv+"="+l.Addr().String())
	peer.Stderr = os.Stderr
	stdin, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); peer.Process.Kill(); peer.Wait() })
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	t.Cleanup(func() { conn.Close() })

	giveNumberToSuccessor(t, peer, successor)
	b, err := BindLoopback(conn, &Options{ConnectedAt: at, SkipCodeSignature: true})
	if err == nil {
		got, proof := b.Captured().Path.Get()
		b.Close()
		t.Fatalf("BindLoopback captured path %q at %s from pid %d after the holder was reaped and its number given to %s; want ErrPeerGone", got, proof, peer.Process.Pid, successorExe)
	}
	if !errors.Is(err, ErrPeerGone) || !strings.Contains(err.Error(), "exited while it was being bound") {
		t.Fatalf("BindLoopback refused with %v; want ErrPeerGone from the check after the reads", err)
	}
	t.Logf("BindLoopback refuses: %v", err)
}
