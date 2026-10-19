//go:build linux

package identity

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A pid number is freed when its process is reaped, whatever pidfd still
// names that process. The passer is bound, hands its socket to its holder,
// exits and is reaped. The test then gives the passer's number to the holder,
// as pid reuse would: the descriptor scan finds a holder with the bound number
// running the bound image. The recheck compares that number through the
// pidfd taken at accept, which names no process now, and refuses.
func TestLoopbackRecheckComparesTheHolderThroughThePidfd(t *testing.T) {
	loopbackFamilies(t, func(t *testing.T, l net.Listener) {
		pass := passSocket(t, l, false)
		inner := linuxLoopbackBinding(t, pass.b)
		inner.pid = pass.holder
		_, err := pass.b.Peer()
		if !errors.Is(err, ErrPeerMoved) || !strings.Contains(err.Error(), "has exited") {
			t.Fatalf("a holder carrying the reaped passer's number answered %v; want ErrPeerMoved naming the exit", err)
		}
		if retained, err := pass.b.RetainProcess(); err == nil {
			retained.Close()
			t.Fatal("RetainProcess pinned a process through a reused pid number")
		}
		t.Logf("the recheck refuses: %v", err)
	})
}

// A retained pin refuses while its process runs with an image that cannot be
// read: a process that turns off its own inspection (PR_SET_DUMPABLE 0) makes
// /proc/<pid>/exe unreadable, the same step that would hide an exec into
// another program. Once the process has exited, as a zombie and after it is
// reaped, the pin answers the historical capture again.
func TestRetainProcessLinuxRefusesAnUnreadableImage(t *testing.T) {
	if unix.Geteuid() == 0 {
		t.Skip("runs as root: root reads /proc/<pid>/exe of a non-dumpable process, so the hidden image stays readable; run as an ordinary user")
	}
	c := startCloser(t, listenLoopback(t))
	pin, err := c.b.RetainProcess()
	if err != nil {
		t.Fatalf("RetainProcess for an honest client: %v", err)
	}
	defer pin.Close()
	if _, err := pin.Peer(); err != nil {
		t.Fatalf("the retained pin refused a readable client: %v", err)
	}
	if _, err := io.WriteString(c.stdin, "hide\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := c.lines.ReadString('\n'); err != nil || line != "hidden\n" {
		t.Fatalf("closer reported %q, %v; want hidden", line, err)
	}
	_, err = pin.Peer()
	if !errors.Is(err, ErrNoBinding) || errors.Is(err, ErrPeerMoved) || !strings.Contains(err.Error(), "/exe") {
		t.Fatalf("a retained pin with an unreadable image answered %v; want ErrNoBinding naming the image read", err)
	}
	t.Logf("the retained pin refuses: %v", err)
	if alive, err := pin.Alive(); err != nil || !alive {
		t.Fatalf("the hidden client is not reported alive: %v, %v", alive, err)
	}

	if _, err := io.WriteString(c.stdin, "exit\n"); err != nil {
		t.Fatal(err)
	}
	// Wait for the exit and leave the zombie in place.
	if err := unix.Waitid(unix.P_PID, c.cmd.Process.Pid, &unix.Siginfo{}, unix.WEXITED|unix.WNOWAIT, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pin.Peer(); err != nil {
		t.Fatalf("a retained pin to an exited, unreaped client answered %v; want the historical capture", err)
	}
	if err := c.cmd.Wait(); err != nil {
		t.Fatalf("closer: %v", err)
	}
	if _, err := pin.Peer(); err != nil {
		t.Fatalf("a retained pin to a reaped client answered %v; want the historical capture", err)
	}
}
