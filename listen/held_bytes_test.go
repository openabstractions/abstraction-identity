package listen

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// withHeldRoom gives the test's callers room for n held calls each.
func withHeldRoom(t *testing.T, n int64) {
	had := heldBytes
	heldBytes = newHeldAccount(n * waitCharge)
	t.Cleanup(func() { heldBytes = had })
}

// serveWaits serves every call on a plain listener: "wait" is a declared
// wait that holds until release closes or its caller leaves, and anything
// else is echoed at once. Each wait that enters its wait signals waiting.
func serveWaits(t *testing.T, ctx context.Context, release <-chan struct{}, waiting chan<- struct{}) string {
	t.Helper()
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				k, err := ReceiveFramed(ctx, c, identity.Need{}, 1<<20)
				if err != nil {
					return
				}
				defer k.Close()
				if string(k.Frame) != "wait" {
					//unchecked: the client checks the echo
					k.Reply(k.Frame)
					return
				}
				err = k.DeclaredWait(0, func(bool) error {
					waiting <- struct{}{}
					select {
					case <-release:
						return nil
					case <-k.WaitContext().Done():
						return k.WaitContext().Err()
					}
				})
				if err == nil {
					//unchecked: the client checks the answer
					k.Reply([]byte("done"))
				}
			}()
		}
	}()
	return endpoint
}

// 80 waits sent at once by one caller, with its read share forced to 4, are
// all read and enter their wait; none is answered busy.
func TestEightyWaitsAtOnceMeetNoBusy(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	withHeldRoom(t, callerRequestBytes/waitCharge)
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	const waits = 80
	release, waiting := make(chan struct{}), make(chan struct{}, waits)
	endpoint := serveWaits(t, ctx, release, waiting)
	replies := make(chan error, waits)
	for range waits {
		go func() {
			reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("wait"))
			if err == nil && string(reply) != "done" {
				err = errors.New("wrong answer " + string(reply))
			}
			replies <- err
		}()
	}
	for range waits {
		select {
		case <-waiting:
		case err := <-replies:
			t.Fatalf("a wait ended before its event: %v", err)
		case <-ctx.Done():
			t.Fatal("not every wait entered its wait")
		}
	}
	close(release)
	for range waits {
		if err := <-replies; err != nil {
			t.Fatal(err)
		}
	}
}

// A caller whose held calls fill its bytes has its next new connection
// answered busy, unread; another caller still has room. Once the caller
// closes one held connection, its next new connection is read.
func TestFullCallerBytesAnswerBusy(t *testing.T) {
	withHeldRoom(t, 8)
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	release, waiting := make(chan struct{}), make(chan struct{}, 8)
	defer close(release)
	endpoint := serveWaits(t, ctx, release, waiting)
	first, leaveFirst := context.WithCancel(ctx)
	defer leaveFirst()
	for i := range 8 {
		callCtx := ctx
		if i == 0 {
			callCtx = first
		}
		go func() {
			//unchecked: these waits end with the test
			(FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(callCtx, []byte("wait"))
		}()
		select {
		case <-waiting:
		case <-ctx.Done():
			t.Fatal("a wait did not enter its wait")
		}
	}
	// Its body is larger than one read step; it is read and discarded.
	if _, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, make([]byte, 100<<10)); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("the ninth connection: %v", err)
	}
	other := RequestCaller{kind: "local", account: "other", program: "other"}
	release2, ok := heldBytes.charge(other)
	if !ok {
		t.Fatal("another caller found no room")
	}
	release2()
	leaveFirst()
	for {
		reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("read"))
		if err == nil {
			if string(reply) != "read" {
				t.Fatalf("answered %q", reply)
			}
			return
		}
		// The closed wait's room returns once its handler sees the close.
		if !errors.Is(err, ErrRequestBusy) || ctx.Err() != nil {
			t.Fatalf("after one held connection closed: %v", err)
		}
	}
}

// An open channel is charged to its caller: with room for one held call,
// the caller's channel holds it, and a new connection is answered busy.
func TestOpenChannelsCountAgainstTheCaller(t *testing.T) {
	withHeldRoom(t, 1)
	s := serveSessions(t, SessionOptions{}, identity.Need{}, echo)
	client := channelClient(t, s.endpoint)
	if _, err := client.ExchangeFrame([]byte("on the channel")); err != nil {
		t.Fatal(err)
	}
	if _, err := (FrameClient{Endpoint: s.endpoint, noChannel: true}).ExchangeFrame([]byte("plain")); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("a new connection beside the open channel: %v", err)
	}
	if _, err := client.ExchangeFrame([]byte("still read")); err != nil {
		t.Fatalf("the open channel: %v", err)
	}
}

// A wait that finds no room runs as expired once its limit passes, holding
// neither room nor place: here the caller's open channel holds its only room.
func TestWaitForRoomEndsAtItsTimeLimit(t *testing.T) {
	withHeldRoom(t, 1)
	s := serveSessions(t, SessionOptions{}, identity.Need{}, func(k *FramedCall) error {
		return k.DeclaredWait(testIdle, func(expired bool) error {
			if expired {
				return k.Reply([]byte("no event"))
			}
			return k.Reply([]byte("ran with room"))
		})
	})
	reply, err := channelClient(t, s.endpoint).ExchangeFrame([]byte("wait"))
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "no event" {
		t.Fatalf("answered %q", reply)
	}
}

// A channel opened by a caller with no room answers its call busy, and the
// caller sees busy, never a closed connection.
func TestAFullCallersChannelAnswersBusy(t *testing.T) {
	withHeldRoom(t, 0)
	s := serveSessions(t, SessionOptions{}, identity.Need{}, echo)
	if _, err := channelClient(t, s.endpoint).ExchangeFrame([]byte("on a full caller's channel")); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("a call on a full caller's channel: %v", err)
	}
}

// A full caller's connections are answered busy, CallerShare of them at
// once, each counted until it closes; past that a connection is closed
// unread. Unproven programs of one account share one count.
func TestBusyAnswersPastCallerShareCloseUnread(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	withHeldRoom(t, 0)
	defer SetIOIdle(time.Until(testEnd(t)))()
	s := serveSessions(t, SessionOptions{}, identity.Need{}, echo)
	// stalled sends a plain header announcing a body that never comes and
	// reports whether it was answered busy.
	stalled := func() (net.Conn, bool) {
		c, err := Dial(s.endpoint)
		if err != nil {
			return nil, false
		}
		if _, err := c.Write([]byte{0, 0, 0, 16}); err != nil {
			c.Close()
			return nil, false
		}
		var b [8]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			c.Close()
			return nil, false
		}
		return c, true
	}
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range 2 {
		c, busy := stalled()
		if !busy {
			t.Fatal("a connection within CallerShare was not answered busy")
		}
		held = append(held, c)
	}
	if _, busy := stalled(); busy {
		t.Fatal("a connection past CallerShare was answered busy")
	}
	held[0].Close()
	held = held[1:]
	for {
		if c, busy := stalled(); busy {
			held = append(held, c)
			break
		}
		if time.Now().After(testEnd(t)) {
			t.Fatal("no busy answer after one of the held connections closed")
		}
	}
	other := RequestCaller{kind: "local", account: "other", program: "other"}
	release, ok := heldBytes.chargeRefusal(other)
	if !ok {
		t.Fatal("another caller found no count")
	}
	release()
	// Two copies of one unproven program share one count.
	copyA := RequestCaller{kind: "local", account: "a", program: "pid:1", unproven: true}
	copyB := RequestCaller{kind: "local", account: "a", program: "pid:2", unproven: true}
	var counted []func()
	for _, c := range []RequestCaller{copyA, copyB, copyA, copyB} {
		if release, ok := heldBytes.chargeRefusal(c); ok {
			counted = append(counted, release)
		}
	}
	for _, release := range counted {
		release()
	}
	if len(counted) != CallerShare() {
		t.Fatalf("two copies of one unproven program got %d busy answers, want %d together", len(counted), CallerShare())
	}
}
