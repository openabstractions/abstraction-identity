package identity

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// startImageChild copies this test binary to a fresh folder under name and
// starts it as a child that ends when its standard input closes.
func startImageChild(t *testing.T, name string) (string, *exec.Cmd, io.WriteCloser) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(image, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(image)
	cmd.Env = append(os.Environ(), waitStdinEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		_ = cmd.Wait()
	})
	return image, cmd, in
}

func childInstance(t *testing.T, cmd *exec.Cmd) Process {
	t.Helper()
	started, err := processCreation(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return Process{PID: cmd.Process.Pid, StartTime: started}
}

func TestWatchProcessInstanceEndFiresAtExit(t *testing.T) {
	ctx, cancel := testContext(t)
	defer cancel()
	_, cmd, in := startImageChild(t, "oa-watch-end.exe")
	ended, err := WatchProcessInstanceEnd(ctx, childInstance(t, cmd))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
		t.Fatal("the watch fired while the process runs")
	default:
	}
	in.Close()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("the watch did not fire at the process's exit")
	}
}

func TestWatchProcessInstanceEndRefusesRecycledPid(t *testing.T) {
	ctx, cancel := testContext(t)
	defer cancel()
	_, cmd, _ := startImageChild(t, "oa-watch-recycled.exe")
	p := childInstance(t, cmd)
	p.StartTime = p.StartTime.Add(-time.Second)
	if ended, err := WatchProcessInstanceEnd(ctx, p); err == nil {
		t.Fatalf("a pid of another start time was watched: %v", ended)
	}
}

func TestProcessInstancesOfImageKeepsOwnAccountAndSession(t *testing.T) {
	image, cmd, _ := startImageChild(t, "oa-instances-image.exe")
	other, _, _ := startImageChild(t, "oa-instances-image.exe")
	if other == image {
		t.Fatal("the two copies share a folder")
	}
	want := childInstance(t, cmd)
	found, err := ProcessInstancesOfImage(t.Context(), image, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || SameProcessInstance(found[0], want) != nil {
		t.Fatalf("found %+v, want only %+v", found, want)
	}
	var session, childSession uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session); err != nil {
		t.Fatal(err)
	}
	if err := windows.ProcessIdToSessionId(uint32(found[0].PID), &childSession); err != nil || childSession != session {
		t.Fatalf("session %d, this process's %d: %v", childSession, session, err)
	}
	if err := os.Remove(image); err == nil {
		t.Fatal("the running image was removed")
	}
	moved := image + ".old"
	if err := os.Rename(image, moved); err != nil {
		t.Fatal(err)
	}
	h, err := fileidKey(moved)
	if err != nil {
		t.Fatal(err)
	}
	found, err = ProcessInstancesOfImage(t.Context(), image, h)
	if err != nil || len(found) != 1 || found[0].PID != want.PID {
		t.Fatalf("by the moved image's key: found %+v, err %v", found, err)
	}
}

func fileidKey(path string) (string, error) {
	id, err := fileid.Resolve(context.Background(), fileid.Self, path, fileid.Options{})
	return id.Key(), err
}

// A watch of a running child gives no ErrPeerGone; a pid read with another
// start time, and a child that ended with no handle left open, give
// ErrPeerGone.
func TestWatchProcessInstanceEndTellsAnEndedProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, cmd, in := startImageChild(t, "ended.exe")
	instance := childInstance(t, cmd)
	other := Process{PID: instance.PID, StartTime: instance.StartTime.Add(-time.Second)}
	if _, err := WatchProcessInstanceEnd(ctx, other); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("a pid with another start time: %v", err)
	}
	in.Close()
	//unchecked: the child's exit code says nothing here.
	_ = cmd.Wait()
	if _, err := WatchProcessInstanceEnd(ctx, instance); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("an ended child: %v", err)
	}
	_, running, _ := startImageChild(t, "running.exe")
	if _, err := WatchProcessInstanceEnd(ctx, childInstance(t, running)); err != nil {
		t.Fatalf("a running child: %v", err)
	}
}
