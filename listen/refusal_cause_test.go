package listen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// lockedBuffer collects log output written from several goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLog sends the package's slog and log lines to a buffer until the
// test ends.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	out := &lockedBuffer{}
	before, beforeOut, beforeFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(out, nil)))
	log.SetOutput(out)
	t.Cleanup(func() { slog.SetDefault(before); log.SetOutput(beforeOut); log.SetFlags(beforeFlags) })
	return out
}

// pastLineExpiry is a wait after which a request in the line is past its
// binding age.
const pastLineExpiry = 2 * lineExpiryAge

func countCause(logged, cause string) int {
	n := 0
	for _, line := range strings.Split(logged, "\n") {
		if strings.Contains(line, "cause="+cause) {
			n++
		}
	}
	return n
}

// A whole request past its binding age in the line is answered busy, never
// dispatched, and the receiver's log names the cause once. The other recheck
// causes read as theirs.
func TestNotDispatchedNamesEachRecheckCause(t *testing.T) {
	logged := captureLog(t)
	endpoint := framedEndpoint(t)
	raw, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(raw, SessionOptions{MaxAge: lineExpiryAge})
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	free, holding := make(chan struct{}), make(chan struct{}, 1)
	serveAdmitted(ctx, l, NewCallAdmission(1), func(k *FramedCall) []byte {
		if string(k.Frame) == "hold" {
			holding <- struct{}{}
			<-free
		}
		return k.Frame
	})
	held := make(chan error, 1)
	go func() {
		_, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("hold"))
		held <- err
	}()
	<-holding
	answered := make(chan error, 1)
	go func() {
		_, err := (FrameClient{Endpoint: endpoint, Sessions: true, noChannel: true}).ExchangeFrameContext(ctx, []byte("late"))
		answered <- err
	}()
	waitLine(t, ctx, nil)
	<-time.After(pastLineExpiry)
	close(free)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	err = <-answered
	if !errors.Is(err, ErrRequestBusy) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("the caller read %v", err)
	}
	if !strings.Contains(err.Error(), "send it again") {
		t.Fatalf("the caller's error %q does not say it may send the request again", err)
	}
	if n := countCause(logged.String(), "binding_age"); n != 1 {
		t.Fatalf("%d lines name binding_age:\n%s", n, logged)
	}
	k := &FramedCall{ctx: ctx}
	for want, err := range map[string]error{
		"binding_age":    fmt.Errorf("wrapped: %w", errSessionExpired),
		"caller_changed": identity.ErrPeerGone,
		"context_ended":  context.Canceled,
	} {
		if got := k.recheckCause(err); got != want {
			t.Errorf("%v reads as %s, want %s", err, got, want)
		}
	}
}

// A full table's refusal names the bytes the caller and all callers hold.
func TestFullRequestTableLogsItsBytes(t *testing.T) {
	logged := captureLog(t)
	withHeldRoom(t, 1)
	s := serveSessions(t, SessionOptions{}, identity.Need{}, echo)
	client := channelClient(t, s.endpoint)
	if _, err := client.ExchangeFrame([]byte("on the channel")); err != nil {
		t.Fatal(err)
	}
	if _, err := (FrameClient{Endpoint: s.endpoint, noChannel: true}).ExchangeFrame([]byte("plain")); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("a new connection beside the open channel: %v", err)
	}
	text := logged.String()
	if !strings.Contains(text, "caller_bytes=") || !strings.Contains(text, "all_bytes=") {
		t.Fatalf("no busy line names the held bytes:\n%s", text)
	}
}

// A refusal with an unknown reason number stays a protocol error.
func TestUnknownRefusalReasonIsAProtocolError(t *testing.T) {
	var b bytes.Buffer
	if err := writeUint32(&b, 3); err != nil {
		t.Fatal(err)
	}
	if err := readRequestRefusal(&b); !errors.Is(err, ErrRequestRefusalProtocol) {
		t.Fatalf("reason 3 reads as %v", err)
	}
}
