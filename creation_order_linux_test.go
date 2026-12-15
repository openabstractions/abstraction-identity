//go:build linux

package identity

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The order of a process's creation and its connection is read on a clock
// that does not jump. The wall clock enters the start time through the boot
// epoch, read once; a clock moved by d after that read is the same as an
// epoch d away from the clock now.

const linuxClockStep = 15 * time.Second

func shiftBootEpoch(t *testing.T, d time.Duration) {
	t.Helper()
	real, err := bootEpoch()
	if err != nil {
		t.Fatal(err)
	}
	saved := bootEpoch
	bootEpoch = func() (time.Time, error) { return real.Add(d), nil }
	t.Cleanup(func() { bootEpoch = saved })
}

// dialingChild starts a child that dials a loopback listener and returns the
// accepted connection and the moment of acceptance.
func dialingChild(t *testing.T) (net.Conn, time.Time) {
	t.Helper()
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
	return conn, at
}

// A peer started before its connection is bound after the clock was set
// back between the two.
func TestLinuxStartBeforeConnectionHoldsAcrossAClockSetBack(t *testing.T) {
	conn, at := dialingChild(t)
	shiftBootEpoch(t, linuxClockStep)
	b, err := BindLoopback(conn, &Options{ConnectedAt: at, SkipCodeSignature: true})
	if err != nil {
		t.Fatalf("a peer started before its connection was refused after the clock went back %v: %v", linuxClockStep, err)
	}
	b.Close()
}

// After a sleep in this program's life the monotonic clock no longer places
// the connection on the boot clock. A start inside the time slept is decided
// on the wall clock; a start before it holds.
func TestLinuxStartAfterConnectionIsRefusedAcrossASleep(t *testing.T) {
	conn, at := dialingChild(t)
	savedNow, savedSlept := bootNow, sleptNow
	t.Cleanup(func() { bootNow, sleptNow = savedNow, savedSlept })
	slept := time.Duration(0)
	sleptNow = func() (time.Duration, error) { d, err := savedSlept(); return d + slept, err }
	bind := func(connectedAt time.Time) error {
		b, err := BindLoopback(conn, &Options{ConnectedAt: connectedAt, SkipCodeSignature: true})
		if err == nil {
			b.Close()
		}
		return err
	}
	// The connection is placed before the child's start, and the system
	// slept for a minute since: the boot clock reads a minute more than the
	// monotonic time accounts for.
	slept = time.Minute
	bootNow = func() (time.Duration, error) { d, err := savedNow(); return d + slept, err }
	if err := bind(at.Add(-(startTimeSlop + time.Second))); !errors.Is(err, ErrPeerMoved) {
		t.Fatalf("a peer started after the connection, with a sleep since: %v, wanted ErrPeerMoved", err)
	}
	if err := bind(at); err != nil {
		t.Fatalf("a peer started before the connection was refused after a sleep: %v", err)
	}
}

// A process started well after the connection existed is refused with the
// clock right, set back and set forward between the two.
func TestLinuxStartAfterConnectionIsRefusedOnEveryClock(t *testing.T) {
	for _, step := range []time.Duration{0, linuxClockStep, -linuxClockStep} {
		t.Run(step.String(), func(t *testing.T) {
			conn, at := dialingChild(t)
			shiftBootEpoch(t, step)
			// The connection is placed three seconds before the child
			// started, past startTimeSlop, on the wall and monotonic
			// readings alike.
			earlier := at.Add(-(startTimeSlop + time.Second))
			if _, err := BindLoopback(conn, &Options{ConnectedAt: earlier, SkipCodeSignature: true}); !errors.Is(err, ErrPeerMoved) {
				t.Fatalf("a peer started after the connection: %v, wanted ErrPeerMoved", err)
			}
		})
	}
}
