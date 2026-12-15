package listen

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const mib = 1 << 20

// largeServer is a session listener that may state a request size. It counts
// the bytes it read, reports what every receive returned, and replies with the
// digest of each request its handler does not answer itself.
type largeServer struct {
	endpoint string
	l        Listener
	witness  *refusalReadWitness
	physical *countingListener
	received chan error
	calls    atomic.Int32
	held     chan *FramedCall
	let      chan struct{}
	wg       sync.WaitGroup
}

// A request that starts with this byte is held by its handler until the test
// lets it go.
const holdByte = 'h'

func serveLarge(t *testing.T, opts SessionOptions, budget time.Duration) *largeServer {
	t.Helper()
	s := &largeServer{endpoint: framedEndpoint(t), witness: &refusalReadWitness{closed: make(chan struct{})},
		received: make(chan error, 64), held: make(chan *FramedCall, 8), let: make(chan struct{})}
	inner, err := Listen(s.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	s.physical = &countingListener{Listener: &refusalWitnessListener{Listener: inner, witness: s.witness}}
	s.l = Sessions(s.physical, opts)
	s.wg.Go(func() {
		for {
			c, err := s.l.Accept()
			if err != nil {
				return
			}
			s.wg.Go(func() {
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				k, err := ReceiveFramed(ctx, c, framingNeed, 0)
				s.received <- err
				if err != nil {
					return
				}
				defer k.Close()
				s.calls.Add(1)
				if len(k.Frame) > 0 && k.Frame[0] == holdByte {
					s.held <- k
					select {
					case <-s.let:
					case <-t.Context().Done():
					}
				}
				//unchecked: the client reports a reply it did not get
				k.Reply(digest(k.Frame))
			})
		}
	})
	t.Cleanup(func() { s.l.Close(); s.wg.Wait() })
	return s
}

func digest(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

func largeFrame(first byte, n int) []byte {
	b := bytes.Repeat([]byte{0, 1, 255, 10}, n/4+1)[:n]
	b[0] = first
	return b
}

func (t *RequestTable) bytesHeld() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.held
}

// waitHeld waits for the table to hold n bytes: a reply can reach the
// client before the handler's Close ends the count.
func waitHeld(t *testing.T, table *RequestTable, n int64) {
	t.Helper()
	for table.bytesHeld() != n {
		if t.Context().Err() != nil {
			t.Fatalf("table holds %d bytes, want %d", table.bytesHeld(), n)
		}
		runtime.Gosched()
	}
}

func mustDigest(t *testing.T, client FrameClient, frame []byte) {
	t.Helper()
	reply, err := client.ExchangeFrame(frame)
	if err != nil || !bytes.Equal(reply, digest(frame)) {
		t.Fatalf("%d bytes: %v", len(frame), err)
	}
}

// A request over one frame is refused in the client, before any of it is
// written, and a request of exactly one frame is served. A client with a
// maximum of its own refuses before it dials. A client with the default
// limit asks the receiver by opening its channel: the endpoint reads the
// opening word alone, whose answer carries no continued bit.
func TestRequestOverOneFrameIsRefusedInTheClient(t *testing.T) {
	s := serveLarge(t, SessionOptions{Capabilities: CapabilityTimeout}, DefaultFrameTimeout)
	client := channelClient(t, s.endpoint)
	own := client
	own.MaxFrame = mib
	if _, err := own.ExchangeFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("own limit, exchange: %v", err)
	}
	if err := own.WriteFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("own limit, one-way: %v", err)
	}
	if got := s.physical.accepted.Load(); got != 0 {
		t.Fatalf("a client with its own limit dialed %d times before its refusal, want none", got)
	}
	for _, c := range []FrameClient{client, client.WithDefaults(0, DefaultMaxFrame)} {
		if _, err := c.ExchangeFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("exchange: %v", err)
		}
		if err := c.WriteFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("one-way: %v", err)
		}
	}
	if got := s.witness.bytes.Load(); got != 4 {
		t.Fatalf("the endpoint read %d bytes before the refusal, want the 4 of the channel's opening word", got)
	}
	mustDigest(t, client, largeFrame(0, mib))
}

func TestRequestTableBounds(t *testing.T) {
	table := NewRequestTable()
	a, b, c := RequestCaller{kind: "local", account: "u", program: "a"}, RequestCaller{kind: "local", account: "u", program: "b"}, PairedCaller("u")
	take := func(who RequestCaller, n int64, want error) func() {
		t.Helper()
		release, err := table.Take(who, n)
		if !errors.Is(err, want) {
			t.Fatalf("take %d: %v, want %v", n, err, want)
		}
		return release
	}
	first := take(a, 64*mib, nil)
	take(a, 64*mib, nil)
	take(a, mib+1, ErrRequestBusy)
	take(b, 128*mib-(mib+1), nil)
	take(b, mib+1, nil)
	take(c, mib+1, ErrRequestBusy)
	for _, who := range []RequestCaller{a, b, c} {
		take(who, mib, nil)
	}
	first()
	first()
	if got := table.bytesHeld(); got != 192*mib {
		t.Fatalf("a repeated release left %d bytes", got)
	}
	take(c, 64*mib, nil)
	take(a, mib+1, ErrRequestBusy)
}

// Bytes an older client sends get the bytes an older receiver answers.
func TestOldClientBytesAreServedUnchanged(t *testing.T) {
	s := serveLarge(t, SessionOptions{PlainFrames: true, Requests: NewRequestTable()}, DefaultFrameTimeout)
	reply := digest([]byte("old"))
	plain := rawDial(t, s.endpoint)
	rawWrite(t, plain, words32(3), []byte("old"))
	rawExpect(t, plain, append(words32(32), reply...))

	session := rawOpen(t, s.endpoint, sessionFlag|3, sessionAccept)
	rawWrite(t, session, []byte("old"))
	rawExpect(t, session, append(words32(sessionFlag|32), reply...))

	channel := rawOpen(t, s.endpoint, channelOpen, sessionAccept|helloAnswered)
	rawWrite(t, channel, rawCall(1, 3), []byte("old"))
	rawExpect(t, channel, append(words32(sessionFlag|32, 1), reply...))

	// A frame over the default maximum ends the connection without a
	// control the older client would not know.
	large := rawDial(t, s.endpoint)
	rawWrite(t, large, words32(mib+1))
	if n, err := io.Copy(io.Discard, large); n != 0 {
		t.Fatalf("an older client was sent %d bytes, %v", n, err)
	}
}

func TestRequestRefusalRequiresAKnownReason(t *testing.T) {
	for _, c := range []struct {
		wire []byte
		want error
	}{
		{words32(1), ErrFrameTooLarge}, {words32(2), ErrRequestBusy}, {words32(0), ErrRequestRefusalProtocol},
		{words32(3), ErrRequestRefusalProtocol}, {[]byte{0, 0}, io.ErrUnexpectedEOF},
	} {
		err, ok := readRefusal(callRefused, bytes.NewReader(c.wire))
		if !ok || !errors.Is(err, c.want) {
			t.Errorf("%x: %v, want %v", c.wire, err, c.want)
		}
	}
}

func testEnd(t *testing.T) time.Time {
	t.Helper()
	end, ok := t.Deadline()
	if !ok {
		t.Skip("run with a test time limit")
	}
	return end
}

func words32(words ...uint32) []byte {
	var b []byte
	for _, w := range words {
		b = binary.BigEndian.AppendUint32(b, w)
	}
	return b
}

func rawCall(id, n uint32) []byte { return words32(sessionFlag|n, id) }

func rawDial(t *testing.T, endpoint string) net.Conn {
	t.Helper()
	c, err := dialFramed(t.Context(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(testEnd(t)); err != nil {
		t.Fatal(err)
	}
	return c
}

// rawOpen sends an opening word and requires its exact answer.
func rawOpen(t *testing.T, endpoint string, word, answer uint32) net.Conn {
	t.Helper()
	c := rawDial(t, endpoint)
	rawWrite(t, c, words32(word))
	rawExpect(t, c, words32(answer))
	return c
}

func rawWrite(t *testing.T, c net.Conn, parts ...[]byte) {
	t.Helper()
	for _, p := range parts {
		if err := writeAll(c, p); err != nil {
			t.Fatal(err)
		}
	}
}

func rawExpect(t *testing.T, c net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("answer %x, %v; want %x", got, err, want)
	}
}

// Only a request that was never dispatched reads ErrRequestNotSent: one over
// the size the client may send, and one the receiver refused. A reply over the
// caller's maximum means the call ran.
func TestOnlyAnUndispatchedRequestReadsNotSent(t *testing.T) {
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	table := newRequestTable(32*mib, 64*mib)
	l := Sessions(inner, SessionOptions{PlainFrames: true, Requests: table})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				k, err := ReceiveFramed(t.Context(), c, framingNeed, 2*mib)
				if err != nil {
					return
				}
				defer k.Close()
				if k.Weigh(int64(k.Frame[0])*mib) == nil {
					//unchecked: the client refuses this reply
					k.Reply(make([]byte, mib+1))
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	for _, sessions := range []bool{true, false} {
		client := FrameClient{Endpoint: endpoint, Timeout: time.Until(testEnd(t)), Sessions: sessions}
		for name, c := range map[string]struct {
			frame   []byte
			notSent bool
		}{
			"over one frame":    {make([]byte, mib+1), true},
			"refused by weight": {[]byte{33}, true},
			"a reply too large": {[]byte{1}, false},
		} {
			_, err := client.ExchangeFrameContext(t.Context(), c.frame)
			if !errors.Is(err, ErrFrameTooLarge) || errors.Is(err, ErrRequestNotSent) != c.notSent {
				t.Errorf("sessions=%v %s: %v", sessions, name, err)
			}
		}
	}
}
