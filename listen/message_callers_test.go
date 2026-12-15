package listen

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

const messageCallerEndpoint = "OA_TEST_MESSAGE_CALLER_ENDPOINT"

// TestMessageCallerHelper is the other program's child of
// TestMessagesOnOneConnectionChargeTheirOwnCallers: it dials the endpoint,
// sends one frame and holds the connection until its input ends.
func TestMessageCallerHelper(t *testing.T) {
	endpoint := os.Getenv(messageCallerEndpoint)
	if endpoint == "" {
		t.Skip("run by TestMessagesOnOneConnectionChargeTheirOwnCallers")
	}
	c, err := Dial(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := []byte("binding")
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := c.Write(append(header[:], payload...)); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
	}
}

// sequenceMessageConn is one message connection that delivers its
// messages in order, each with its own binding.
type sequenceMessageConn struct {
	testMessageConn
	messages []receivedMessage
}

func (c *sequenceMessageConn) receiveMessage(_ context.Context, limit uint32) (receivedMessage, error) {
	if len(c.messages) == 0 {
		return receivedMessage{}, errors.New("no more messages")
	}
	m := c.messages[0]
	c.messages = c.messages[1:]
	return m, nil
}

// otherProgramBinding is the binding of a child process started from a
// copy of this test binary at another path: another program.
func otherProgramBinding(t *testing.T) *identity.Binding {
	t.Helper()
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
	endpoint := framedEndpoint(t)
	listener, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	helper := exec.CommandContext(t.Context(), other, "-test.run=^TestMessageCallerHelper$", "-test.timeout=0")
	helper.Env = append(os.Environ(), messageCallerEndpoint+"="+endpoint)
	hold, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	helper.Stdout, helper.Stderr = os.Stderr, os.Stderr
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		hold.Close()
		//unchecked: the helper ends with its input
		helper.Wait()
	})
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	call, err := ReceiveFramed(t.Context(), accepted, framingNeed, 32)
	if err != nil {
		t.Fatal(err)
	}
	binding := call.binding
	t.Cleanup(func() { binding.Close(); call.Close() })
	return binding
}

// Two messages on one connection carry two identities, the second a child
// process of another program: each message's request is charged to its own
// caller, and the second is charged to the child's program.
func TestMessagesOnOneConnectionChargeTheirOwnCallers(t *testing.T) {
	mine, other := messageTestBinding(t), otherProgramBinding(t)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	reply := func(context.Context, []byte) error { return nil }
	conn := &sequenceMessageConn{messages: []receivedMessage{
		{frame: []byte("first"), binding: mine, done: done, reply: reply},
		{frame: []byte("second"), binding: other, done: done, reply: reply},
	}}
	table := NewRequestTable()
	size := int64(DefaultMaxFrame) + 1
	var callers []RequestCaller
	for range 2 {
		call, err := ReceiveFramed(t.Context(), conn, framingNeed, 16)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := call.Peer()
		if err != nil {
			t.Fatal(err)
		}
		caller := CallerOf(peer)
		release, err := table.Take(caller, size)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		callers = append(callers, caller)
	}
	if callers[0] == callers[1] {
		t.Fatalf("both messages were charged to %+v", callers[0])
	}
	if callers[1].unproven || filepath.Base(callers[1].program) == filepath.Base(callers[0].program) {
		t.Fatalf("the child's message was charged to %+v; want the other program", callers[1])
	}
	table.mu.Lock()
	first, second := table.callers[callers[0]], table.callers[callers[1]]
	table.mu.Unlock()
	if first != size || second != size {
		t.Fatalf("charges %d and %d; want %d under each caller", first, second, size)
	}
}
