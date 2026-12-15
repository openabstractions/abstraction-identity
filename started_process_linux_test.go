//go:build linux && go1.26

package identity

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
)

func startChild(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func openFile(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestLinuxStartedProcessRunsItsFile(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip(err)
	}
	cmd := startChild(t, sleep, "30")
	pin, err := BindStartedProcess(cmd.Process)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	peer, err := pin.Peer()
	if err != nil {
		t.Fatal(err)
	}
	p, err := peer.Process.AtLeast(ProofBound)
	if err != nil || p.PID != cmd.Process.Pid || p.Generation == 0 {
		t.Fatalf("process %+v %v", p, err)
	}
	u, err := peer.User.AtLeast(ProofKernel)
	if err != nil || u.UID != os.Geteuid() {
		t.Fatalf("user %+v %v", u, err)
	}
	if _, ok := peer.Namespaces(); !ok {
		t.Fatal("no namespaces read")
	}
	if err := pin.RunsFile(openFile(t, sleep)); err != nil {
		t.Fatalf("RunsFile of its own image: %v", err)
	}
	if err := pin.RunsFile(openFile(t, "/proc/self/exe")); !errors.Is(err, ErrNotProven) {
		t.Fatalf("RunsFile of another file = %v, want ErrNotProven", err)
	}
}

func TestLinuxStartedProcessExecToAnotherFileRefuses(t *testing.T) {
	sh, err1 := exec.LookPath("sh")
	sleep, err2 := exec.LookPath("sleep")
	if err1 != nil || err2 != nil {
		t.Skip(err1, err2)
	}
	cmd := exec.Command(sh, "-c", "read x; exec "+sleep+" 30")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pin, err := BindStartedProcess(cmd.Process)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	shFile := openFile(t, sh)
	if err := pin.RunsFile(shFile); err != nil {
		t.Fatalf("before exec: %v", err)
	}
	if _, err := in.Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	for {
		err := pin.RunsFile(shFile)
		if errors.Is(err, ErrNotProven) {
			break
		}
		if err != nil {
			t.Fatalf("after exec: %v, want ErrNotProven", err)
		}
		if ctx.Err() != nil {
			t.Fatal("the shell never exec'd")
		}
	}
	if err := pin.RunsFile(openFile(t, sleep)); err != nil {
		t.Fatalf("RunsFile of the exec'd image: %v", err)
	}
}

func TestLinuxStartedProcessReapedIsGone(t *testing.T) {
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip(err)
	}
	cmd := exec.Command(truePath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pin, bindErr := BindStartedProcess(cmd.Process)
	_ = cmd.Wait()
	if bindErr != nil {
		if errors.Is(bindErr, ErrPeerGone) {
			return
		}
		t.Fatal(bindErr)
	}
	defer pin.Close()
	if err := pin.RunsFile(openFile(t, truePath)); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("RunsFile after reap = %v, want ErrPeerGone", err)
	}
	if live, err := pin.Alive(); live || err != nil {
		t.Fatalf("Alive after reap = %v %v", live, err)
	}
}

func TestLinuxBindRefusesAProcessThatIsNotOurChild(t *testing.T) {
	parent, err := os.FindProcess(os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	pin, err := BindStartedProcess(parent)
	if err == nil {
		pin.Close()
		t.Fatal("bound a process this test did not start")
	}
	if !errors.Is(err, ErrNotProven) && !errors.Is(err, ErrNoBinding) {
		t.Fatalf("err = %v", err)
	}
}
