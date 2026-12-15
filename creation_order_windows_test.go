//go:build oa_identitytest && windows

package identity

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/internal/creation"
)

// The order of a process's creation and its connection is read on a clock
// that does not jump. These tests move the wall clock seen by the code at the
// one place it reads a creation: a clock set back by d after a process was
// created makes that creation read d later against every later wall reading.

const clockStep = 15 * time.Second

// shiftCreation makes the creation of each listed pid read shifted on the
// wall clock; noInterrupt also drops the kernel's interrupt reading.
func shiftCreation(t *testing.T, noInterrupt bool, shifts map[int]time.Duration) {
	t.Helper()
	restore := creation.SetHookForTest(func(pid uint32, c creation.Time) creation.Time {
		if d, ok := shifts[int(pid)]; ok {
			c.Wall = c.Wall.Add(d)
			if noInterrupt {
				c.Interrupt = 0
			}
		}
		return c
	})
	t.Cleanup(restore)
}

type orderPeer struct {
	pid  int
	bind func(at time.Time) error
}

// pipePeer starts a child that connects to a pipe and returns once the
// server has accepted it, with the moment of acceptance.
func pipePeer(t *testing.T) (orderPeer, time.Time) {
	name := pipeName(t)
	server := listen(t, name)
	child := startChildClient(t, name, "clock")
	at := accept(t, server)
	readFrom(t, server)
	return orderPeer{pid: child.Process.Pid, bind: func(at time.Time) error {
		b, err := Bind(Handle(server), &Options{ConnectedAt: at, SkipCodeSignature: true})
		if err == nil {
			b.Close()
		}
		return err
	}}, at
}

// loopbackPeer starts a child that dials a loopback listener and returns
// once the connection is accepted, with the moment of acceptance.
func loopbackPeer(t *testing.T) (orderPeer, time.Time) {
	l := listenLoopback(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), loopbackDialEnv+"="+l.Addr().String())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	conn, err := l.Accept()
	at := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatalf("the dialer did not report: %v", err)
	}
	return orderPeer{pid: cmd.Process.Pid, bind: func(at time.Time) error {
		b, err := BindLoopback(conn.(net.Conn), &Options{ConnectedAt: at, SkipCodeSignature: true})
		if err == nil {
			b.Close()
		}
		return err
	}}, at
}

var orderTransports = []struct {
	name  string
	start func(*testing.T) (orderPeer, time.Time)
}{{"pipe", pipePeer}, {"loopback", loopbackPeer}}

// A peer created before its connection is bound after the clock was set back
// between the two. With no interrupt reading the wall clock decides, as it
// always has.
func TestCreationBeforeConnectionHoldsAcrossAClockSetBack(t *testing.T) {
	for _, tr := range orderTransports {
		t.Run(tr.name, func(t *testing.T) {
			peer, at := tr.start(t)
			shiftCreation(t, false, map[int]time.Duration{peer.pid: clockStep})
			if err := peer.bind(at); err != nil {
				t.Fatalf("a peer created before its connection was refused after the clock went back %v: %v", clockStep, err)
			}
		})
		t.Run(tr.name+"/wall clock only", func(t *testing.T) {
			peer, at := tr.start(t)
			shiftCreation(t, true, map[int]time.Duration{peer.pid: clockStep})
			if err := peer.bind(at); !errors.Is(err, ErrPeerMoved) {
				t.Fatalf("with no interrupt reading: %v, wanted ErrPeerMoved", err)
			}
		})
	}
}

// A process created after the connection existed is refused with the clock
// right, set back and set forward between the two.
func TestCreationAfterConnectionIsRefusedOnEveryClock(t *testing.T) {
	for _, tr := range orderTransports {
		for _, step := range []time.Duration{0, -clockStep, clockStep} {
			t.Run(tr.name+"/"+step.String(), func(t *testing.T) {
				before := time.Now()
				peer, _ := tr.start(t)
				shiftCreation(t, false, map[int]time.Duration{peer.pid: step})
				if err := peer.bind(before); !errors.Is(err, ErrPeerMoved) {
					t.Fatalf("a peer created after the connection: %v, wanted ErrPeerMoved", err)
				}
			})
		}
	}
}

// startWaitingChild starts this test binary as a child that waits on stdin.
func startWaitingChild(t *testing.T) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), waitStdinEnv+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	return cmd
}

// A parent stays the parent after the clock was set back between its
// creation and its child's, and a later process is refused as a parent with
// the clock right, set back and set forward. Each shift places a creation
// clockStep from the other one on the wall clock.
func TestParentOrderHoldsAcrossClockSteps(t *testing.T) {
	child := startWaitingChild(t)
	childProc, err := ProcessInstance(child.Process)
	if err != nil {
		t.Fatal(err)
	}
	self, err := SelfProcess()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := processInstance(os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	// toAfter shifts a so that it reads clockStep after b.
	toAfter := func(a, b Process) time.Duration { return b.StartTime.Sub(a.StartTime) + clockStep }
	t.Run("launcher", func(t *testing.T) {
		shiftCreation(t, false, map[int]time.Duration{self.PID: toAfter(self, childProc)})
		p, err := launcherOf(childProc, &Options{SkipCodeSignature: true})
		if err != nil {
			t.Fatalf("the parent was refused after the clock went back %v: %v", clockStep, err)
		}
		if got, _ := p.Process.Get(); got.PID != self.PID {
			t.Fatalf("launcher pid %d, want %d", got.PID, self.PID)
		}
	})
	t.Run("parent process", func(t *testing.T) {
		shiftCreation(t, false, map[int]time.Duration{parent.PID: toAfter(parent, self)})
		if _, err := ParentProcess(); err != nil {
			t.Fatalf("ParentProcess after the clock went back: %v", err)
		}
	})
	for name, shift := range map[string]time.Duration{
		"clock right":       0,
		"clock set back":    toAfter(self, childProc),
		"clock set forward": -clockStep,
	} {
		t.Run("later process/"+name, func(t *testing.T) {
			shiftCreation(t, false, map[int]time.Duration{self.PID: shift})
			self, err := SelfProcess()
			if err != nil {
				t.Fatal(err)
			}
			if !createdAfter(childProc, self) || createdAfter(self, childProc) {
				t.Fatalf("the child does not order after this process")
			}
		})
	}
}

// A binding's times keep their monotonic readings, so the deadlines a
// service derives from them count elapsed time.
func TestBindingTimesKeepTheMonotonicReading(t *testing.T) {
	name := pipeName(t)
	server := listen(t, name)
	startChildClient(t, name, "clock")
	at := accept(t, server)
	readFrom(t, server)
	b, err := Bind(Handle(server), &Options{ConnectedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if at := b.BoundAt(); at.Round(0) == at {
		t.Fatal("BoundAt has no monotonic reading")
	}
	until := b.EvidenceValidUntil()
	if until.IsZero() {
		t.Fatal("the code check gave no evidence time")
	}
	if until.Round(0) == until {
		t.Fatal("EvidenceValidUntil has no monotonic reading")
	}
}
