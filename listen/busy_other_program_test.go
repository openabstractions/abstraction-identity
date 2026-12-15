package listen

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

const busyOtherEndpoint = "OA_TEST_BUSY_OTHER_ENDPOINT"

// TestBusyOtherProgramHelper is the second program of
// TestAnotherProgramsCallsRunPastAFullCaller: on each input line it makes a
// call on a new connection and one on a new channel, then reports.
func TestBusyOtherProgramHelper(t *testing.T) {
	endpoint := os.Getenv(busyOtherEndpoint)
	if endpoint == "" {
		t.Skip("run by TestAnotherProgramsCallsRunPastAFullCaller")
	}
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		answer := "answered"
		if reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(t.Context(), []byte("plain")); err != nil || string(reply) != "plain" {
			answer = fmt.Sprintf("plain call: %q %v", reply, err)
		} else if reply, err := (FrameClient{Endpoint: endpoint, Timeout: channelTestCall}).ExchangeFrameContext(t.Context(), []byte("channel")); err != nil || string(reply) != "channel" {
			answer = fmt.Sprintf("channel call: %q %v", reply, err)
		}
		// The channel's charge ends with it.
		closeChannels()
		fmt.Println(answer)
	}
}

// While one program holds its whole room and CallerShare busy connections
// that stall, another program's calls on a new connection and a new
// channel are answered: before, while those connections are held, and after.
func TestAnotherProgramsCallsRunPastAFullCaller(t *testing.T) {
	withHeldRoom(t, 1)
	defer SetIOIdle(timeUntilEnd(t))()
	s := serveSessions(t, SessionOptions{}, identity.Need{}, echo)

	// The other program is a copy of this test binary at another path.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other-program"+filepath.Ext(exe))
	if err := os.WriteFile(other, data, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := exec.CommandContext(t.Context(), other, "-test.run=^TestBusyOtherProgramHelper$", "-test.timeout=0")
	helper.Env = append(os.Environ(), busyOtherEndpoint+"="+s.endpoint)
	ask, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	helper.Stderr = os.Stderr
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ask.Close()
		//unchecked: the helper ends with its input
		helper.Wait()
	}()
	answers := bufio.NewScanner(out)
	calls := func(when string) {
		t.Helper()
		if _, err := io.WriteString(ask, "call\n"); err != nil {
			t.Fatal(err)
		}
		for answers.Scan() {
			line := answers.Text()
			if line == "answered" {
				return
			}
			if strings.HasPrefix(line, "plain call:") || strings.HasPrefix(line, "channel call:") {
				t.Fatalf("%s: the other program's %s", when, line)
			}
		}
		t.Fatalf("%s: the other program ended: %v", when, answers.Err())
	}

	calls("before")
	waitNoHeldCalls(t)
	// This program fills its room with an open channel.
	mine := channelClient(t, s.endpoint)
	if _, err := mine.ExchangeFrame([]byte("on the channel")); err != nil {
		t.Fatal(err)
	}
	// Its stalled connections are answered busy, CallerShare at once, and
	// stay open.
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range CallerShare() {
		c, err := Dial(s.endpoint)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		if _, err := c.Write([]byte{0, 0, 0, 16}); err != nil {
			t.Fatal(err)
		}
		var b [8]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatalf("a stalled connection within CallerShare: %v", err)
		}
	}
	calls("while this program is full")
	// Still held: each is waiting for its body, so a byte more is read.
	for _, c := range held {
		if _, err := c.Write([]byte{0}); err != nil {
			t.Fatalf("a held connection closed before the other program's calls ended: %v", err)
		}
	}
	for _, c := range held {
		c.Close()
	}
	held = nil
	closeChannels()
	waitNoHeldCalls(t)
	calls("after")
}

// waitNoHeldCalls returns once no caller holds room. The listener frees a
// call's room when it reads the end of its connection, which is after the
// caller closed it.
func waitNoHeldCalls(t *testing.T) {
	t.Helper()
	for {
		heldBytes.mu.Lock()
		callers, freed := len(heldBytes.callers), heldBytes.freed
		heldBytes.mu.Unlock()
		if callers == 0 {
			return
		}
		select {
		case <-freed:
		case <-t.Context().Done():
			t.Fatalf("%d callers still hold room", callers)
		case <-time.After(timeUntilEnd(t)):
			t.Fatalf("%d callers still hold room", callers)
		}
	}
}

func timeUntilEnd(t *testing.T) time.Duration {
	t.Helper()
	return time.Until(testEnd(t))
}
