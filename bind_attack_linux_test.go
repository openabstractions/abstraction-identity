//go:build linux

package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func execPathOf(pid int) (string, error) {
	p, _, err := processExe(pid)
	return p, err
}

// TestExecAfterConnectKeepsTheFirstCaptureAndTheBindingRefusesIt is the whole
// point of bind.go and the process-instance record, on one connection.
//
// The peer connects honestly as this test binary and then replaces itself with
// /bin/cat. Its pid does not change, its start time does not change, and
// SO_PEERCRED still names it correctly - so every guard the pid-based path has
// is satisfied, and /proc/<pid>/exe now names /bin/cat. A service that granted
// on "the caller is /bin/cat" would have granted to a program that was never
// /bin/cat.
//
// The binding captured the image path at accept and refuses. A later lookup
// of the same process instance answers the path of its first capture
// (instances_linux.go), the test binary, so it is not fooled either. Both
// halves are asserted here so that neither can regress quietly.
func TestExecAfterConnectKeepsTheFirstCaptureAndTheBindingRefusesIt(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skipf("this kernel cannot bind a peer at all: %s", why)
	}
	// /proc/<pid>/exe is the file the kernel mapped, not the name used to
	// reach it: on a uutils-coreutils system /bin/cat is a symlink and the
	// link resolves elsewhere. That is itself the point of the CONTRACT's
	// warning that a path is a name, so the test compares the same thing the
	// kernel reports.
	victim, verr := filepath.EvalSymlinks("/bin/cat")
	if verr != nil {
		t.Skipf("no /bin/cat to impersonate: %v", verr)
	}

	l, path := listenUnix(t)
	a := startAttacker(t, execDriftEnv, path, os.Stderr)
	conn, at := acceptOnly(t, l)

	b := bindOrFail(t, conn, at)

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	captured, _ := b.Captured().Path.Get()
	if !sameFile(captured, self) {
		t.Fatalf("the binding captured %q; the peer was %q", captured, self)
	}

	a.release(t)
	waitForExe(t, a.pid(), victim)

	t.Run("the lookup keeps the first capture", func(t *testing.T) {
		p, err := OfConn(conn, &Options{ConnectedAt: at})
		if err != nil {
			t.Fatalf("OfConn: %v", err)
		}
		got, proof := p.Path.Get()
		t.Logf("OfHandle says path=%q at %s; /proc names %q", got, proof, victim)
		if !sameFile(got, self) {
			t.Fatalf("the lookup says %q, not the first capture %q", got, self)
		}
		if proof != ProofBound {
			t.Fatalf("the first capture came back at %s, not %s", proof, ProofBound)
		}
	})

	t.Run("the binding refuses", func(t *testing.T) {
		p, err := b.Peer()
		if err == nil {
			t.Fatalf("the binding answered %v; it should have refused", p)
		}
		if !errors.Is(err, ErrPeerMoved) {
			t.Fatalf("the binding refused with %v; expected ErrPeerMoved", err)
		}
		t.Logf("Bind refuses: %v", err)
		if err := b.Check(Need{Path: ProofBound}); !errors.Is(err, ErrPeerMoved) {
			t.Fatalf("Binding.Check let the policy through: %v", err)
		}
	})
}

// TestBindingSurvivesAnHonestPeer keeps the refusal above from being satisfied
// by a binding that refuses everything.
func TestBindingSurvivesAnHonestPeer(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skipf("this kernel cannot bind a peer at all: %s", why)
	}
	l, path := listenUnix(t)
	startChildClient(t, path, "hello", true)
	conn, at := acceptOnly(t, l)

	b := bindOrFail(t, conn, at)
	for i := 0; i < 3; i++ {
		if _, err := b.Peer(); err != nil {
			t.Fatalf("an honest peer was refused on check %d: %v", i, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := b.Check(Need{User: ProofKernel, Process: ProofKernel, Path: ProofBound}); err != nil {
		t.Fatalf("an honest peer failed the policy this platform advertises: %v", err)
	}
}

// TestAnExitedPeerAdmitsNoFurtherFrame is the reuse half: the connection's
// binding stops answering once the process it pinned has exited.
//
// Ruling RULING-2026-12-02-outside-review-fixes section R and contract ID-T9:
// a process that inherited or was passed the socket must not send frames
// under the exited caller's identity, so a recheck answers ErrPeerGone. The
// capture stays readable for logs and still names the exited process.
func TestAnExitedPeerAdmitsNoFurtherFrame(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skipf("this kernel cannot bind a peer at all: %s", why)
	}
	l, path := listenUnix(t)
	cmd := startChildClient(t, path, "hello", true)
	conn, at := acceptOnly(t, l)
	b := bindOrFail(t, conn, at)

	want, _ := b.Captured().Path.Get()
	cmd.Process.Kill()
	cmd.Wait()

	deadline := time.Now().Add(10 * time.Second)
	for {
		live, err := b.Alive()
		if err != nil {
			t.Fatalf("Alive: %v", err)
		}
		if !live {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the binding never noticed the peer had gone")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if _, err := b.Peer(); !errors.Is(err, ErrPeerGone) || errors.Is(err, ErrPeerMoved) {
		t.Fatalf("an exited peer's binding answered %v; want ErrPeerGone", err)
	}
	if err := b.Check(Need{Path: ProofBound}); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("Check after the peer exited answered %v; want ErrPeerGone", err)
	}
	if got, proof := b.Captured().Path.Get(); got != want || proof < ProofBound {
		t.Fatalf("the capture now says %q at %s; it captured %q", got, proof, want)
	}
}

// TestLinuxCeilingNamesItsBinding is the Ceiling half of the contract: a
// machine that cannot bind must say so rather than degrade quietly. On a
// 4.4 kernel this test passes by asserting the refusal.
func TestLinuxCeilingNamesItsBinding(t *testing.T) {
	l := Ceiling()
	if l.Transport != "unix" {
		t.Fatalf("transport is %q", l.Transport)
	}
	if l.Binding == "" {
		t.Fatal("Ceiling did not say what binds a peer here, or what is missing")
	}
	ok, _ := pidfdSupport()
	if l.Bindable != ok {
		t.Fatalf("Ceiling says Bindable=%v; SO_PEERPIDFD probe says %v", l.Bindable, ok)
	}
	t.Logf("%v", l)
	t.Logf("binding: %s", l.Binding)

	if !ok {
		l2, path := listenUnix(t)
		startChildClient(t, path, "hello", true)
		conn, at := acceptOnly(t, l2)
		if _, err := BindConn(conn, &Options{ConnectedAt: at}); !errors.Is(err, ErrNoBinding) {
			t.Fatalf("a kernel with no SO_PEERPIDFD bound a peer anyway: %v", err)
		}
	}
}
