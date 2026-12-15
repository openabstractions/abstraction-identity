//go:build linux

package listen

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"golang.org/x/sys/unix"
)

const deferredCodePeerSocket = "OA_TEST_DEFERRED_CODE_PEER_SOCKET"

// TestLinuxDeferredCodePeerHelper is the peer: it connects and holds the
// connection until its stdin closes.
func TestLinuxDeferredCodePeerHelper(t *testing.T) {
	path := os.Getenv(deferredCodePeerSocket)
	if path == "" {
		return
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.Copy(io.Discard, os.Stdin)
}

// testBudget is half the time the test has left, so a wait that fails
// still leaves the test time to report.
func testBudget(t *testing.T) context.Context {
	ctx := t.Context()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		t.Cleanup(cancel)
	}
	return ctx
}

// startPeer runs program as a peer of socket, and is what ends it.
func startPeer(t *testing.T, program, socket string) func() {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), program, "-test.run=^TestLinuxDeferredCodePeerHelper$")
	cmd.Env = append(os.Environ(), deferredCodePeerSocket+"="+socket)
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { hold.Close(); cmd.Wait() }) }
	t.Cleanup(stop)
	return stop
}

// fifoSignedProgram copies this test binary into a new folder under the
// home folder, with a named pipe that has no writer at <program>.p7s.
func fifoSignedProgram(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "oa-fifo-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	program := filepath.Join(dir, "fifo-tool")
	if err := os.WriteFile(program, image, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(program+identity.DetachedSignatureSuffix, 0o600); err != nil {
		t.Fatal(err)
	}
	return program
}

type accepted struct {
	conn Conn
	err  error
}

func acceptInto(l Listener, out chan<- accepted) {
	c, err := l.Accept()
	out <- accepted{c, err}
}

func waitAccepted(ctx context.Context, t *testing.T, ch <-chan accepted, who string) Conn {
	t.Helper()
	select {
	case a := <-ch:
		if a.err != nil {
			t.Fatalf("%s: accept: %v", who, a.err)
		}
		return a.conn
	case <-ctx.Done():
		t.Fatalf("%s was never accepted", who)
		return nil
	}
}

func waitBound(ctx context.Context, t *testing.T, c Conn, who string) *identity.Binding {
	t.Helper()
	type bound struct {
		b   *identity.Binding
		err error
	}
	ch := make(chan bound, 1)
	go func() { b, err := c.Bind(); ch <- bound{b, err} }()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("%s: bind: %v", who, r.err)
		}
		return r.b
	case <-ctx.Done():
		t.Fatalf("%s got no binding", who)
		return nil
	}
}

func listenForTest(t *testing.T) (Listener, string) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s", "deferred.sock")
	l, err := Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, socket
}

// TestLinuxSignatureNamedPipeHoldsUpNoOtherConnection: a program with a
// named pipe at <program>.p7s is bound as unsigned, and a program that
// connects after it still gets its answer.
func TestLinuxSignatureNamedPipeHoldsUpNoOtherConnection(t *testing.T) {
	ctx := testBudget(t)
	l, socket := listenForTest(t)
	ch := make(chan accepted, 2)

	startPeer(t, fifoSignedProgram(t), socket)
	go acceptInto(l, ch)
	first := waitAccepted(ctx, t, ch, "the program with a named pipe signature")
	defer first.Close()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	startPeer(t, self, socket)
	go acceptInto(l, ch)
	second := waitAccepted(ctx, t, ch, "the second program")
	defer second.Close()
	if b := waitBound(ctx, t, second, "the second program"); b.Captured().Path.String() == "" {
		t.Fatal("the second program's binding names no path")
	}

	b := waitBound(ctx, t, first, "the program with a named pipe signature")
	code, proof := b.Captured().Code.Get()
	if proof != identity.ProofUnsigned || code.Trusted {
		t.Fatalf("named pipe signature: code %+v at %v", code, proof)
	}
}

func fdTargets() []string {
	entries, _ := os.ReadDir("/proc/self/fd")
	var out []string
	for _, e := range entries {
		target, _ := os.Readlink("/proc/self/fd/" + e.Name())
		out = append(out, e.Name()+"="+target)
	}
	return out
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// closedCycle runs one peer whose connection is closed on the line after
// accept, and ends the peer.
func closedCycle(ctx context.Context, t *testing.T, l Listener, program, socket string) {
	t.Helper()
	stop := startPeer(t, program, socket)
	ch := make(chan accepted, 1)
	go acceptInto(l, ch)
	c := waitAccepted(ctx, t, ch, "the program")
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := c.Bind(); err == nil {
		t.Fatalf("a closed connection bound to %v", b.Captured().Path)
	}
	stop()
}

// TestLinuxConnectionClosedBeforeBindingLeavesNothing: a connection closed
// on the line after accept leaves no goroutine and no descriptor once its
// code check ends and its program exits. The first cycle starts what the
// package keeps for its whole life.
func TestLinuxConnectionClosedBeforeBindingLeavesNothing(t *testing.T) {
	ctx := testBudget(t)
	l, socket := listenForTest(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settled := func(goroutines, descriptors int) bool {
		for {
			runtime.GC()
			if runtime.NumGoroutine() <= goroutines && openDescriptors(t) <= descriptors {
				return true
			}
			if ctx.Err() != nil {
				return false
			}
			runtime.Gosched()
		}
	}
	closedCycle(ctx, t, l, self, socket)
	// A leak per connection shows over three cycles whatever the first
	// cycle still had in flight when the count was taken.
	goroutines, descriptors := runtime.NumGoroutine(), openDescriptors(t)
	for range 3 {
		closedCycle(ctx, t, l, self, socket)
	}
	if !settled(goroutines, descriptors) {
		t.Fatalf("goroutines %d -> %d, descriptors %d -> %d: %v", goroutines, runtime.NumGoroutine(), descriptors, openDescriptors(t), fdTargets())
	}
}
