//go:build windows || linux

package identity

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// inheritedServerEnv names the listener a helper child inherited: the handle
// value on Windows, and on Linux "3", the first of exec.Cmd's ExtraFiles.
const inheritedServerEnv = "OA_IDENTITY_INHERITED_SERVER"

// relistenEnv asks the helper to call listen(2) again on its inherited
// listener before it accepts, which on Linux makes the kernel record it as
// the listener's process.
const relistenEnv = "OA_IDENTITY_INHERITED_RELISTEN"

// TestInheritedServerHelperProcess is the engine the inherited-endpoint tests
// start: it accepts on the listener it inherited, holds each connection, and
// prints one line once it serves.
func TestInheritedServerHelperProcess(t *testing.T) {
	handle := os.Getenv(inheritedServerEnv)
	if handle == "" {
		return
	}
	serveInheritedListener(handle, os.Getenv(relistenEnv) != "")
}

// jobOf is a job that holds exactly cmd's process.
func jobOf(cmd *exec.Cmd) TreeContains {
	return func(pid int, _ time.Time) (bool, error) { return cmd.Process != nil && pid == cmd.Process.Pid, nil }
}

// noJob is a job that holds no process.
func noJob(int, time.Time) (bool, error) { return false, nil }

// handOver creates an AF_UNIX listener at path the way an engine launcher
// does, starts the helper with it as its one inherited handle, closes this
// process's copy and returns once the helper serves.
func handOver(t *testing.T, path string, relisten bool) *exec.Cmd {
	t.Helper()
	child := startWithInheritedListener(t, path, relisten)
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	return child
}

func dialInherited(t *testing.T, path string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// ID-T8, inherited endpoint: the kernel names the launcher for a listener it
// created and handed to the engine's tree, and the binding admits it.
func TestBindInheritedUnixServerAdmitsTheHandedOverListener(t *testing.T) {
	path := socketPath(t)
	child := handOver(t, path, false)
	conn := dialInherited(t, path)
	binding, err := BindInheritedUnixServer(conn, jobOf(child))
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close()
	peer, err := binding.Peer()
	if err != nil {
		t.Fatal(err)
	}
	process, proof := peer.Process.Get()
	if proof < ProofBound || process.PID != os.Getpid() && process.PID != child.Process.Pid {
		t.Fatalf("bound %+v at %s; wanted this launcher %d or the engine %d", process, proof, os.Getpid(), child.Process.Pid)
	}
	if !strings.Contains(strings.Join(peer.Notes, "\n"), "inherited endpoint") {
		t.Fatalf("the peer does not say it is an inherited endpoint's server: %q", peer.Notes)
	}
	if _, err := binding.Peer(); err != nil {
		t.Fatalf("a recheck refused the handed-over listener: %v", err)
	}
}

// ID-T8, inherited endpoint: a listener another process of the same account
// put at the path after the handover names that process, which is neither
// the launcher nor a member of the engine's job, and is refused.
func TestBindInheritedUnixServerRefusesASubstitutedSocket(t *testing.T) {
	path := socketPath(t)
	child := handOver(t, path, false)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove the endpoint's socket file: %v", err)
	}
	stranger := unixServerChild(t, path)
	conn := dialInherited(t, path)
	binding, err := BindInheritedUnixServer(conn, jobOf(child))
	if binding != nil {
		binding.Close()
	}
	if !errors.Is(err, ErrPeerMoved) {
		t.Fatalf("a socket stranger %d substituted at the path: %v; wanted ErrPeerMoved", stranger.Process.Pid, err)
	}
}

// ID-T8, inherited endpoint: a stranger of the same account that listens on
// a path of its own is refused, and is admitted only when the job names it a
// member.
func TestBindInheritedUnixServerRefusesAStranger(t *testing.T) {
	path := socketPath(t)
	stranger := unixServerChild(t, path)
	conn := dialInherited(t, path)
	if binding, err := BindInheritedUnixServer(conn, noJob); !errors.Is(err, ErrPeerMoved) {
		if binding != nil {
			binding.Close()
		}
		t.Fatalf("a stranger's listener: %v; wanted ErrPeerMoved", err)
	}
	member := dialInherited(t, path)
	binding, err := BindInheritedUnixServer(member, jobOf(stranger))
	if err != nil {
		t.Fatalf("a member of the engine's job serving the endpoint: %v", err)
	}
	binding.Close()
}

// ID-T8, inherited endpoint: a job that cannot be asked refuses rather than
// admits, and no job at all is no binding.
func TestBindInheritedUnixServerNeedsAJob(t *testing.T) {
	path := socketPath(t)
	unixServerChild(t, path)
	conn := dialInherited(t, path)
	if _, err := BindInheritedUnixServer(conn, nil); !errors.Is(err, ErrNoBinding) {
		t.Fatalf("no job: %v; wanted ErrNoBinding", err)
	}
	broken := func(int, time.Time) (bool, error) { return false, errors.New("job closed") }
	if _, err := BindInheritedUnixServer(conn, broken); !errors.Is(err, ErrNoBinding) {
		t.Fatalf("a job that cannot answer: %v; wanted ErrNoBinding", err)
	}
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	if _, err := BindInheritedUnixServer(near, noJob); !errors.Is(err, ErrUnsupportedConn) {
		t.Fatalf("an in-memory connection: %v; wanted ErrUnsupportedConn", err)
	}
}
