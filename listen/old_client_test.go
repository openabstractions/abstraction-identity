package listen

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// oldClientVariable names a program built from the published 0.9.0 listen
// client: it takes an endpoint and calls of the form "s:<first byte>:<length>"
// (a session) or "p:..." (one plain exchange), and prints "reply <n>" or
// "error <text>" for each.
const oldClientVariable = "OA_IPC_CLIENT_0_9_0"

// TestPublishedClientAgainstThisReceiver runs the 0.9.0 client against a
// receiver of this tree. Small requests are answered as before. A request the
// receiver refuses for its weight ends that call with an error the client
// reports and nothing else: the client does not hang, the next call is
// answered, and a request over 1 MiB is refused by the client itself.
func TestPublishedClientAgainstThisReceiver(t *testing.T) {
	program := os.Getenv(oldClientVariable)
	if program == "" {
		t.Skip(oldClientVariable + " names no 0.9.0 client")
	}
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(inner, SessionOptions{PlainFrames: true, Requests: newRequestTable(32*mib, 64*mib)})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				ctx, cancel := context.WithDeadline(t.Context(), testEnd(t))
				defer cancel()
				k, err := ReceiveFramed(ctx, c, framingNeed, 0)
				if err != nil {
					return
				}
				defer k.Close()
				if k.Weigh(int64(k.Frame[0])*mib) == nil {
					//unchecked: the client reports a reply it did not get
					k.Reply(k.Frame)
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	ctx, cancel := context.WithDeadline(t.Context(), testEnd(t))
	defer cancel()
	out, err := exec.CommandContext(ctx, program, endpoint,
		"s:1:5", "s:40:5", "s:1:7", "p:1:5", "p:40:5", "p:1:9", "s:1:1048577").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	want := []string{"reply 5", "error", "reply 7", "reply 5", "error", "reply 9", "error"}
	if len(lines) != len(want) {
		t.Fatalf("the 0.9.0 client printed %q", lines)
	}
	for i, w := range want {
		if !strings.HasPrefix(strings.TrimSpace(lines[i]), w) {
			t.Errorf("call %d: %q, want %q", i, lines[i], w)
		}
	}
	t.Logf("the 0.9.0 client read:\n%s", out)
}
