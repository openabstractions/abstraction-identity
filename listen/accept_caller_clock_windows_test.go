//go:build oa_identitytest && windows

package listen

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/internal/creation"
)

const clockStep = 15 * time.Second

// acceptedChild accepts one pipe connection from a child of this test binary
// on the real listener and returns the accepted pipe and the child's pid.
func acceptedChild(t *testing.T) (*pipeConn, int) {
	t.Helper()
	endpoint := framedEndpoint(t)
	l, err := ListenFramed(endpoint, Program)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestFramedRetainProcessChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), "OA_FRAMED1608_CHILD="+endpoint)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Wait() })
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var inner Conn = c
	if cp, ok := inner.(*channelPipe); ok {
		inner, _ = cp.conn.(Conn)
	}
	p, ok := inner.(*pipeConn)
	if !ok {
		t.Fatalf("the listener accepted a %T", c)
	}
	return p, cmd.Process.Pid
}

func shiftChild(t *testing.T, pid int, d time.Duration) {
	t.Cleanup(creation.SetHookForTest(func(got uint32, c creation.Time) creation.Time {
		if int(got) == pid {
			c.Wall = c.Wall.Add(d)
		}
		return c
	}))
}

// The order of a process's creation and its connection is read on a clock
// that does not jump: a caller created before its pipe connected is named
// after the clock was set back between the two.
func TestAcceptCallerHoldsAcrossAClockSetBack(t *testing.T) {
	p, pid := acceptedChild(t)
	shiftChild(t, pid, clockStep)
	if _, named := acceptCaller(p); !named {
		t.Fatalf("a caller created before its connection was not named after the clock went back %v", clockStep)
	}
}

// A process created after the connection existed is not named, with the
// clock right, set back and set forward between the two.
func TestAcceptCallerRefusesALaterProcessOnEveryClock(t *testing.T) {
	for _, step := range []time.Duration{0, -clockStep, clockStep} {
		t.Run(step.String(), func(t *testing.T) {
			before := time.Now()
			p, pid := acceptedChild(t)
			shiftChild(t, pid, step)
			p.at = before
			if _, named := acceptCaller(p); named {
				t.Fatal("a process created after the connection was named")
			}
		})
	}
}
