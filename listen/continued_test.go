package listen

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
)

// Requests in parts through the real listener,
// session listener, channel, ReceiveFramedContinued and FrameClient.

// partsServer serves a session listener whose handlers receive with receive.
type partsServer struct {
	endpoint string
	l        Listener
	calls    chan *FramedCall
	wg       sync.WaitGroup
}

func servePartsWith(t *testing.T, opts SessionOptions, takeParts bool, handle func(*FramedCall) error) *partsServer {
	t.Helper()
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	s := &partsServer{endpoint: endpoint, l: Sessions(inner, opts), calls: make(chan *FramedCall, 64)}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := s.l.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				ctx, cancel := context.WithTimeout(t.Context(), DefaultFrameTimeout)
				defer cancel()
				receive := ReceiveFramed
				if takeParts {
					receive = ReceiveFramedContinued
				}
				k, err := receive(ctx, c, framingNeed, 0)
				if err != nil {
					return
				}
				defer k.Close()
				select {
				case s.calls <- k:
				default:
					// Only the first calls are kept for a test to look at.
				}
				//unchecked: each test reads the outcome at the client
				handle(k)
			}()
		}
	}()
	t.Cleanup(func() { s.l.Close(); s.wg.Wait() })
	return s
}

// digestReply reads the whole request through Request and answers its length
// and SHA-256, and whether it came in parts.
func digestReply(k *FramedCall) error {
	h := sha256.New()
	buf := make([]byte, 64<<10)
	n, err := io.CopyBuffer(h, k.Request(), buf)
	if err != nil {
		return err
	}
	return k.Reply(fmt.Appendf(nil, "%d %x %t", n, h.Sum(nil), k.Continued()))
}

func wantDigest(frame []byte, parts bool) string {
	return fmt.Sprintf("%d %x %t", len(frame), sha256.Sum256(frame), parts)
}

func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>13)
	}
	return b
}

func TestContinuedRequestsArriveWhole(t *testing.T) {
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, digestReply)
	client := channelClient(t, s.endpoint)
	for _, tc := range []struct {
		name  string
		size  int
		parts bool
	}{
		{"one frame", int(DefaultMaxFrame), false},
		{"one frame and one byte", int(DefaultMaxFrame) + 1, true},
		{"three frames", 3 * int(DefaultMaxFrame), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := patterned(tc.size)
			reply, err := client.ExchangeFrame(frame)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := string(reply), wantDigest(frame, tc.parts); got != want {
				t.Fatalf("receiver read %s, want %s", got, want)
			}
		})
	}
	t.Run("one-way", func(t *testing.T) {
		frame := patterned(2*int(DefaultMaxFrame) + 5)
		if err := client.WriteFrame(frame); err != nil {
			t.Fatal(err)
		}
	})
}

// A request of 200 MiB crosses with flat memory: the client writes its own
// buffer and the handler reads each part straight from the channel.
func TestContinuedRequestOf200MiBKeepsMemoryFlat(t *testing.T) {
	if testing.Short() {
		t.Skip("200 MiB")
	}
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, digestReply)
	client := FrameClient{Endpoint: s.endpoint, Timeout: time.Minute}
	t.Cleanup(closeChannels)
	frame := patterned(200 << 20)
	want := wantDigest(frame, true)
	// Open the channel first: its buffers are no part of the request.
	if _, err := client.ExchangeFrame([]byte("open")); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	reply, err := client.ExchangeFrame(frame)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != want {
		t.Fatalf("receiver read %s, want %s", reply, want)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Fatalf("a 200 MiB request allocated %d MiB on its way; parts are read in place", grew>>20)
	}
}

// A handler slower than its sender holds the sender back: the receiver takes
// the next part only once the handler has read the last one.
func TestContinuedRequestWaitsForASlowReader(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		r := k.Request()
		var one [1]byte
		if _, err := io.ReadFull(r, one[:]); err != nil {
			return err
		}
		close(started)
		<-resume
		rest, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		return k.Reply(fmt.Appendf(nil, "%d", 1+len(rest)))
	})
	client := channelClient(t, s.endpoint)
	// More than a pipe buffers: the sender must wait for the handler.
	frame := patterned(8 * int(DefaultMaxFrame))
	done := make(chan error, 1)
	var reply []byte
	go func() {
		var err error
		reply, err = client.ExchangeFrame(frame)
		done <- err
	}()
	<-started
	select {
	case err := <-done:
		t.Fatalf("the call ended while its handler read nothing: %v", err)
	case <-time.After(quietWindow):
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprint(len(frame)); string(reply) != want {
		t.Fatalf("handler read %s bytes, want %s", reply, want)
	}
}

// A sender that stops in the middle cancels its call: the handler's read
// fails, it takes nothing, and the channel carries the next call.
func TestContinuedRequestSenderThatStopsLeavesNothingTaken(t *testing.T) {
	firstPart := make(chan struct{})
	readEnd := make(chan error, 1)
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		if !k.Continued() {
			return k.Reply(k.Frame)
		}
		r := k.Request()
		if _, err := io.ReadFull(r, make([]byte, DefaultMaxFrame)); err != nil {
			readEnd <- err
			return err
		}
		close(firstPart)
		_, err := io.ReadAll(r)
		readEnd <- err
		return err
	})
	client := channelClient(t, s.endpoint)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := client.ExchangeFrameContext(ctx, patterned(64*int(DefaultMaxFrame)))
		done <- err
	}()
	<-firstPart
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped call returned %v, want context.Canceled", err)
	}
	select {
	case err := <-readEnd:
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("the handler read a request whose sender stopped to an end: %v", err)
		}
	case <-time.After(channelTestCall):
		t.Fatal("the handler's read did not end")
	}
	if reply, err := client.ExchangeFrame([]byte("next")); err != nil || string(reply) != "next" {
		t.Fatalf("the channel's next call: %q, %v", reply, err)
	}
}

// A channel that ends during a request ends its call: the handler's read
// fails, written on the wire by hand.
func TestContinuedRequestOnAChannelThatEnds(t *testing.T) {
	readEnd := make(chan error, 1)
	started := make(chan struct{})
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		close(started)
		_, err := io.ReadAll(k.Request())
		readEnd <- err
		return err
	})
	conn := openRawChannel(t, s.endpoint, true)
	part := patterned(1000)
	if _, err := conn.Write(append(partsRequestHead(1, len(part)), part...)); err != nil {
		t.Fatal(err)
	}
	// The channel ends once its call is at the handler: a call whose caller
	// is gone before its caller check reaches no handler.
	select {
	case <-started:
	case <-time.After(channelTestCall):
		t.Fatal("the call reached no handler")
	}
	//unchecked: the test reads the handler's outcome
	conn.Close()
	select {
	case err := <-readEnd:
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("the handler read a request whose channel ended to an end: %v", err)
		}
	case <-time.After(channelTestCall):
		t.Fatal("the handler's read did not end")
	}
}

// A handler that takes no parts refuses the call as too large at its first
// part; the client reports it as never sent, and the channel goes on.
func TestContinuedRequestRefusedForAPlainMethod(t *testing.T) {
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, false, echo)
	client := channelClient(t, s.endpoint)
	_, err := client.ExchangeFrame(patterned(16 * int(DefaultMaxFrame)))
	if !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("got %v, want ErrFrameTooLarge and ErrRequestNotSent", err)
	}
	if reply, err := client.ExchangeFrame([]byte("next")); err != nil || string(reply) != "next" {
		t.Fatalf("the channel's next call: %q, %v", reply, err)
	}
}

// A receiver whose channel answer lacks the bit receives no byte of a request
// over one frame: the call fails as too large before any write.
func TestContinuedRequestToAReceiverWithoutTheBit(t *testing.T) {
	s := servePartsWith(t, SessionOptions{}, true, echo)
	client := channelClient(t, s.endpoint)
	if reply, err := client.ExchangeFrame([]byte("open")); err != nil || string(reply) != "open" {
		t.Fatalf("%q, %v", reply, err)
	}
	<-s.calls
	_, err := client.ExchangeFrame(patterned(int(DefaultMaxFrame) + 1))
	if !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("got %v, want ErrFrameTooLarge and ErrRequestNotSent", err)
	}
	select {
	case <-s.calls:
		t.Fatal("a receiver without the bit received the oversized call")
	default:
	}
}

// fakeReceiver answers a channel opening with answer, or closes after the
// opening word when answer is zero, as 0.9.0 does, and reports every byte a
// client sends after the opening word.
func fakeReceiver(t *testing.T, answer uint32) (endpoint string, after <-chan int) {
	t.Helper()
	endpoint = framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan int, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var word [4]byte
		if _, err := io.ReadFull(c, word[:]); err != nil {
			return
		}
		if answer == 0 {
			got <- 0
			return
		}
		binary.BigEndian.PutUint32(word[:], answer)
		if _, err := c.Write(word[:]); err != nil {
			return
		}
		n, _ := io.Copy(io.Discard, c)
		got <- int(n)
	}()
	t.Cleanup(func() { l.Close() })
	return endpoint, got
}

// A new client with a receiver that predates the bit: a preview receiver with
// channels and a 0.9.0 receiver without. Neither receives a byte of the
// request.
func TestContinuedRequestNewClientOlderReceiver(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer uint32
	}{
		{"channel without the bit", helloAcceptWord | CapabilityTimeout | capabilityParkedWait},
		{"0.9.0, no channels", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint, after := fakeReceiver(t, tc.answer)
			client := channelClient(t, endpoint)
			_, err := client.ExchangeFrame(patterned(3 * int(DefaultMaxFrame)))
			if !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
				t.Fatalf("got %v, want ErrFrameTooLarge and ErrRequestNotSent", err)
			}
			closeChannels()
			select {
			case n := <-after:
				if n != 0 {
					t.Fatalf("the older receiver read %d bytes after the opening word", n)
				}
			case <-time.After(channelTestCall):
				t.Fatal("the older receiver's connection stayed open")
			}
		})
	}
}

// openRawChannel opens a channel by hand and checks the bit in its answer.
func openRawChannel(t *testing.T, endpoint string, wantBit bool) io.ReadWriteCloser {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), channelTestCall)
	defer cancel()
	conn, err := dialFramed(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], channelOpen)
	if _, err := conn.Write(word[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, word[:]); err != nil {
		t.Fatal(err)
	}
	answer := binary.BigEndian.Uint32(word[:])
	if answer&helloTagsWord != helloAcceptWord {
		t.Fatalf("channel answer %#x", answer)
	}
	if got := answer&CapabilityContinued != 0; got != wantBit {
		t.Fatalf("channel answer %#x: continued bit %t, want %t", answer, got, wantBit)
	}
	return conn
}

// The answer tags of a hello or channel opening.
const (
	helloTagsWord   = uint32(framing.HelloTags)
	helloAcceptWord = uint32(framing.HelloAccept)
)

// A 0.9.0 client, written as its bytes, with a receiver that takes parts: the
// session hello's answer carries no continued bit, and a session call and a
// plain exchange are answered as before.
func TestContinuedRequestReceiverServesThe090Client(t *testing.T) {
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, digestReply)
	ctx, cancel := context.WithTimeout(t.Context(), channelTestCall)
	defer cancel()
	body := []byte("hello from 0.9.0")
	want := wantDigest(body, false)

	conn, err := dialFramed(ctx, s.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], sessionHello)
	if _, err := conn.Write(word[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, word[:]); err != nil {
		t.Fatal(err)
	}
	answer := binary.BigEndian.Uint32(word[:])
	if answer&helloTagsWord != helloAcceptWord || answer&CapabilityContinued != 0 {
		t.Fatalf("session hello answer %#x: want an accept without the continued bit", answer)
	}
	request := binary.BigEndian.AppendUint32(nil, sessionFlag|uint32(len(body)))
	if _, err := conn.Write(append(request, body...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, word[:]); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, binary.BigEndian.Uint32(word[:])&lengthMask)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != want {
		t.Fatalf("session reply %q, want %q", reply, want)
	}

	plain, err := dialFramed(ctx, s.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if _, err := plain.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrameFrom(plain, 0)
	if err != nil || !bytes.Equal(got, []byte(want)) {
		t.Fatalf("plain reply %q, %v; want %q", got, err, want)
	}
}

// Small calls go on beside a 64 MiB request on the same channel: their words
// travel between its parts. The test logs their latency, how long a
// large request holds the line ahead of them, and requires every one to be answered.
func TestContinuedRequestBesideOtherCalls(t *testing.T) {
	if testing.Short() {
		t.Skip("64 MiB")
	}
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		if !k.Continued() {
			return k.Reply(k.Frame)
		}
		return digestReply(k)
	})
	client := FrameClient{Endpoint: s.endpoint, Timeout: time.Minute}
	t.Cleanup(closeChannels)
	if _, err := client.ExchangeFrame([]byte("open")); err != nil {
		t.Fatal(err)
	}
	frame := patterned(64 << 20)
	big := make(chan error, 1)
	start := time.Now()
	go func() {
		reply, err := client.ExchangeFrame(frame)
		if err == nil && string(reply) != wantDigest(frame, true) {
			err = fmt.Errorf("receiver read %s", reply)
		}
		big <- err
	}()
	var latencies []time.Duration
	var bigTook time.Duration
	for done := false; !done; {
		select {
		case err := <-big:
			if err != nil {
				t.Fatal(err)
			}
			bigTook, done = time.Since(start), true
		default:
			at := time.Now()
			if reply, err := client.ExchangeFrame([]byte("small")); err != nil || string(reply) != "small" {
				t.Fatalf("a small call beside the large request: %q, %v", reply, err)
			}
			latencies = append(latencies, time.Since(at))
		}
	}
	slices.Sort(latencies)
	if len(latencies) == 0 {
		t.Logf("64 MiB request took %v; no small call ran beside it", bigTook)
		return
	}
	t.Logf("64 MiB request took %v; %d small calls beside it: median %v, 99th %v, max %v", bigTook, len(latencies),
		latencies[len(latencies)/2], latencies[len(latencies)*99/100], latencies[len(latencies)-1])
}

// A dispatcher that reads the envelope's head and finds a method that takes
// no parts refuses the call with RefuseParts: the client reads it as too
// large and never sent.
func TestContinuedRequestRefusedByItsDispatcher(t *testing.T) {
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		if !k.Continued() {
			return k.Reply(k.Frame)
		}
		head := make([]byte, 64)
		if _, err := io.ReadFull(k.Request(), head); err != nil {
			return err
		}
		return k.RefuseParts()
	})
	client := channelClient(t, s.endpoint)
	_, err := client.ExchangeFrame(patterned(4 * int(DefaultMaxFrame)))
	if !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("got %v, want ErrFrameTooLarge and ErrRequestNotSent", err)
	}
	if reply, err := client.ExchangeFrame([]byte("next")); err != nil || string(reply) != "next" {
		t.Fatalf("the channel's next call: %q, %v", reply, err)
	}
}

// A request that fits one frame goes as one ordinary request, on the channel
// every call opens: no part, and no exchange of its own before it.
func TestRequestOfOneFrameGoesAsOneRequest(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	words := make(chan [3]uint32, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var b [12]byte
		if _, err := io.ReadFull(c, b[:4]); err != nil {
			return
		}
		binary.BigEndian.PutUint32(b[:4], helloAcceptWord|CapabilityContinued)
		if _, err := c.Write(b[:4]); err != nil {
			return
		}
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		words <- [3]uint32{binary.BigEndian.Uint32(b[:4]), binary.BigEndian.Uint32(b[4:8]), binary.BigEndian.Uint32(b[8:])}
	}()
	client := channelClient(t, endpoint)
	client.Timeout = time.Second
	go client.ExchangeFrame(patterned(int(DefaultMaxFrame)))
	select {
	case w := <-words:
		if w[0] != sessionFlag|DefaultMaxFrame || w[1] != 1 {
			t.Fatalf("the first words after the opening were %#x, call %d: want one request of one frame, call 1", w[0], w[1])
		}
	case <-time.After(channelTestCall):
		t.Fatal("the receiver read no request")
	}
}

// rawRequest writes one ordinary channel request of body under id.
func rawRequest(t *testing.T, conn io.Writer, id uint32, body []byte) {
	t.Helper()
	head := binary.BigEndian.AppendUint32(nil, sessionFlag|uint32(len(body)))
	head = binary.BigEndian.AppendUint32(head, id)
	if _, err := conn.Write(append(head, body...)); err != nil {
		t.Fatal(err)
	}
}

// rawReply reads the next reply word, call id and body within limit.
func rawReply(t *testing.T, conn io.ReadWriteCloser, limit time.Duration) (word, id uint32, body []byte) {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		var h [8]byte
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			got <- err
			return
		}
		word, id = binary.BigEndian.Uint32(h[:4]), binary.BigEndian.Uint32(h[4:])
		if word < controlFloor {
			body = make([]byte, word&lengthMask)
			_, err := io.ReadFull(conn, body)
			got <- err
			return
		}
		got <- nil
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(limit):
		//unchecked: the test fails on the missing reply
		conn.Close()
		<-got
		t.Fatalf("no reply within %v", limit)
	}
	return word, id, body
}

// Requests in parts whose senders pause hold none of their caller's reading
// slots: with more of them open than a caller has slots, a further call with
// a body over 64 KiB is answered at once.
func TestContinuedRequestsHoldNoReadingSlot(t *testing.T) {
	open := CallerShare() + 1
	taken := make(chan struct{}, open)
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		if !k.Continued() {
			return k.Reply(fmt.Appendf(nil, "%d", len(k.Frame)))
		}
		r := k.Request()
		if _, err := io.ReadFull(r, make([]byte, 1000)); err != nil {
			return err
		}
		taken <- struct{}{}
		_, err := io.ReadAll(r)
		return err
	})
	conn := openRawChannel(t, s.endpoint, true)
	part := patterned(1000)
	for id := uint32(1); id <= uint32(open); id++ {
		if _, err := conn.Write(append(partsRequestHead(id, len(part)), part...)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-taken:
		case <-time.After(channelTestCall):
			t.Fatalf("part %d reached no handler", id)
		}
	}
	rawRequest(t, conn, uint32(open)+1, patterned(100<<10))
	word, id, body := rawReply(t, conn, 2*time.Second)
	if id != uint32(open)+1 || word&sessionFlag == 0 || string(body) != fmt.Sprint(100<<10) {
		t.Fatalf("reply %#x for call %d: %q", word, id, body)
	}
}

// The session's age bounds a sender that drips its parts: a part that
// arrives after the binding's maximum age fails the handler's read, before
// the request ends, and every later read fails the same way.
func TestContinuedRequestDrippedPastTheSessionAgeFails(t *testing.T) {
	readEnd := make(chan error, 2)
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true, MaxAge: drippedAge}, true, func(k *FramedCall) error {
		r := k.Request()
		_, err := io.ReadAll(r)
		readEnd <- err
		_, again := r.Read(make([]byte, 1))
		readEnd <- again
		return err
	})
	conn := openRawChannel(t, s.endpoint, true)
	part := patterned(1000)
	if _, err := conn.Write(append(partsRequestHead(1, len(part)), part...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(pastDrippedAge)
	if _, err := conn.Write(append(partsRequestHead(1, len(part)), part...)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readEnd:
		if !errors.Is(err, errSessionExpired) {
			t.Fatalf("a part past the session's age read as %v, want the expiry", err)
		}
		if again := <-readEnd; !errors.Is(again, errSessionExpired) {
			t.Fatalf("the next read after the expiry returned %v", again)
		}
	case <-time.After(channelTestCall):
		t.Fatal("a dripping sender still held its handler")
	}
	// Nothing ran: the call is refused busy, so its caller sends it again.
	if reason := rawRefusal(t, conn, 1); reason != reasonBusy {
		t.Fatalf("the expired request was refused with reason %d, want busy", reason)
	}
}

// rawRefusal reads controls until the refusal of call id and returns its
// reason; the channel's closing marker may come first.
func rawRefusal(t *testing.T, conn io.ReadWriteCloser, id uint32) uint32 {
	t.Helper()
	got := make(chan uint32, 1)
	go func() {
		defer close(got)
		var h [8]byte
		for {
			if _, err := io.ReadFull(conn, h[:]); err != nil {
				return
			}
			word, call := binary.BigEndian.Uint32(h[:4]), binary.BigEndian.Uint32(h[4:])
			switch {
			case word == sessionClosing:
				continue
			case word == callRefused && call == id:
				if _, err := io.ReadFull(conn, h[:4]); err != nil {
					return
				}
				got <- binary.BigEndian.Uint32(h[:4])
				return
			}
			return
		}
	}()
	select {
	case reason, ok := <-got:
		if !ok {
			t.Fatalf("call %d got no refusal", id)
		}
		return reason
	case <-time.After(channelTestCall):
		//unchecked: the test fails on the missing refusal
		conn.Close()
		t.Fatalf("call %d got no refusal", id)
	}
	return 0
}

// A request in parts takes the host's place at its end: while its sender
// pauses, a host with one place serves another call at once.
func TestContinuedRequestTakesItsPlaceAtItsEnd(t *testing.T) {
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(inner, SessionOptions{ContinuedRequests: true})
	gate := NewCallAdmission(1)
	taken := make(chan struct{}, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			release, ok := gate.Take(c)
			if !ok {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer release()
				k, err := ReceiveFramedContinued(t.Context(), c, framingNeed, 0)
				if err != nil {
					return
				}
				defer k.Close()
				if !k.Continued() {
					//unchecked: the test reads the reply
					k.Reply(k.Frame)
					return
				}
				r := k.Request()
				if _, err := io.ReadFull(r, make([]byte, 1000)); err != nil {
					return
				}
				taken <- struct{}{}
				rest, err := io.ReadAll(r)
				if err == nil {
					//unchecked: the test reads the reply
					k.Reply(fmt.Appendf(nil, "%d", 1000+len(rest)))
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); wg.Wait() })
	conn := openRawChannel(t, endpoint, true)
	part := patterned(1000)
	if _, err := conn.Write(append(partsRequestHead(1, len(part)), part...)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-taken:
	case <-time.After(channelTestCall):
		t.Fatal("the request in parts reached no handler")
	}
	rawRequest(t, conn, 2, []byte("other"))
	if _, id, body := rawReply(t, conn, 2*time.Second); id != 2 || string(body) != "other" {
		t.Fatalf("call %d answered %q, want call 2 answered other", id, body)
	}
	rawRequest(t, conn, 1, []byte("end"))
	if _, id, body := rawReply(t, conn, channelTestCall); id != 1 || string(body) != "1003" {
		t.Fatalf("call %d answered %q, want call 1 answered 1003", id, body)
	}
}

func TestHeadEnvelopeNamesServiceAndMethod(t *testing.T) {
	head := []byte(`{"version": 1, "service": "abstraction.inference/chat@4", "method": "Start", "arguments": {"messages": [{"text": "a long`)
	if got, want := string(headEnvelope(head)), `{"service":"abstraction.inference/chat@4","method":"Start"}`; got != want {
		t.Fatalf("head names %s, want %s", got, want)
	}
}

// A part on a channel whose opening answer lacked the bit ends the channel.
func TestPartOnAChannelWithoutTheBitEndsIt(t *testing.T) {
	s := servePartsWith(t, SessionOptions{}, true, echo)
	conn := openRawChannel(t, s.endpoint, false)
	part := patterned(1000)
	if _, err := conn.Write(append(partsRequestHead(1, len(part)), part...)); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, make([]byte, 8))
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the receiver answered a part it never offered to take")
		}
	case <-time.After(channelTestCall):
		//unchecked: the test fails on the open channel
		conn.Close()
		t.Fatal("the channel stayed open after a part it never offered to take")
	}
}

// A receiver that declines the channel for now is busy: the client sends
// nothing of the request and may send it again.
func TestContinuedRequestToADecliningReceiverIsBusy(t *testing.T) {
	endpoint, after := fakeReceiver(t, uint32(framing.HelloDecline)|CapabilityContinued)
	client := channelClient(t, endpoint)
	_, err := client.ExchangeFrame(patterned(3 * int(DefaultMaxFrame)))
	if !errors.Is(err, ErrRequestBusy) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("got %v, want ErrRequestBusy and ErrRequestNotSent", err)
	}
	closeChannels()
	select {
	case n := <-after:
		if n != 0 {
			t.Fatalf("the declining receiver read %d bytes after the opening word", n)
		}
	case <-time.After(channelTestCall):
		t.Fatal("the declining receiver's connection stayed open")
	}
}

// A call cancelled while its part waits on a receiver that takes nothing
// returns at once: the cancellation interrupts the write.
func TestContinuedRequestCancelledInAWrite(t *testing.T) {
	release := make(chan struct{})
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		<-release
		return nil
	})
	// Registered after the server's cleanup, so it runs first: the server
	// waits for this handler.
	t.Cleanup(func() { close(release) })
	client := channelClient(t, s.endpoint)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := client.ExchangeFrameContext(ctx, patterned(64*int(DefaultMaxFrame)))
		done <- err
	}()
	time.Sleep(quietWindow)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(channelTestCall):
		t.Fatal("a cancelled call stayed in its part's write")
	}
}

// A handler that answers before the request ends gives the call that answer:
// the client stops sending, and the channel carries the next call.
func TestContinuedRequestAnsweredBeforeItsEnd(t *testing.T) {
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		if !k.Continued() {
			return k.Reply(k.Frame)
		}
		if _, err := io.ReadFull(k.Request(), make([]byte, 1000)); err != nil {
			return err
		}
		return k.Reply([]byte("early"))
	})
	client := channelClient(t, s.endpoint)
	reply, err := client.ExchangeFrame(patterned(32 * int(DefaultMaxFrame)))
	if err != nil || string(reply) != "early" {
		t.Fatalf("got %q, %v; want the handler's early answer", reply, err)
	}
	if reply, err := client.ExchangeFrame([]byte("next")); err != nil || string(reply) != "next" {
		t.Fatalf("the channel's next call: %q, %v", reply, err)
	}
}

// Whole requests in parts that wait for the host's place hold their caller's
// reading slots, as requests in one frame do: a caller's waiting requests
// stay bounded.
func TestContinuedRequestsWaitingForAPlaceHoldReadingSlots(t *testing.T) {
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(inner, SessionOptions{ContinuedRequests: true})
	gate := NewCallAdmission(1)
	hold := make(chan struct{})
	callers := make(chan RequestCaller, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			release, ok := gate.Take(c)
			if !ok {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer release()
				k, err := ReceiveFramedContinued(t.Context(), c, framingNeed, 0)
				if err != nil {
					return
				}
				defer k.Close()
				if !k.Continued() {
					callers <- k.callerOf(k.binding)
					<-hold
					//unchecked: the test reads the reply
					k.Reply(k.Frame)
					return
				}
				if n, err := io.Copy(io.Discard, k.Request()); err == nil {
					//unchecked: the test reads the reply
					k.Reply(fmt.Appendf(nil, "%d", n))
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); wg.Wait() })
	client := FrameClient{Endpoint: endpoint, Timeout: time.Minute}
	t.Cleanup(closeChannels)
	held := make(chan error, 1)
	go func() {
		_, err := client.ExchangeFrame([]byte("hold"))
		held <- err
	}()
	caller := <-callers
	waiting := CallerShare() + 1
	done := make(chan error, waiting)
	for range waiting {
		go func() {
			_, err := client.ExchangeFrame(patterned(2 * int(DefaultMaxFrame)))
			done <- err
		}()
	}
	full := false
	for deadline := time.Now().Add(channelTestCall); time.Now().Before(deadline) && !full; time.Sleep(10 * time.Millisecond) {
		requestReading.mu.Lock()
		if s := requestReading.callers[caller]; s != nil {
			full = len(s.slots) == cap(s.slots)
		}
		requestReading.mu.Unlock()
	}
	close(hold)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	for range waiting {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if !full {
		t.Fatalf("%d whole requests waiting for the place held no reading slots of their caller", waiting)
	}
}

// A cancel that comes before a part's write starts stops the write: no byte
// of the part leaves.
func TestPartWriteSeesAnEarlierCancel(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		var word [4]byte
		if _, err := io.ReadFull(c, word[:]); err != nil {
			return
		}
		binary.BigEndian.PutUint32(word[:], helloAcceptWord|CapabilityContinued)
		//unchecked: the client reports a failed opening
		c.Write(word[:])
		// The receiver reads nothing more until the test ends.
		<-t.Context().Done()
		c.Close()
	}()
	client := channelClient(t, endpoint)
	ch, plain, err := client.channel(t.Context(), client.poolKey())
	if err != nil || plain != nil {
		t.Fatalf("channel: %v", err)
	}
	// The interrupt comes late, as when the cancel lands between the
	// deadline and the watch: only the check before the write stops it.
	beforePartInterrupt = func() { time.Sleep(lateInterrupt) }
	t.Cleanup(func() { beforePartInterrupt = nil })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ch.wm.Lock()
	n, err := ch.writeCancellable(ctx, partsRequestHead(1, 4<<20), patterned(4<<20), time.Time{})
	ch.wm.Unlock()
	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled part wrote %d bytes: %v", n, err)
	}
}

// A call cancelled before its next part leaves keeps the channel: nothing
// partial is on the wire, and the channel's next call is answered.
func TestContinuedRequestCancelledBetweenPartsKeepsTheChannel(t *testing.T) {
	taken := make(chan struct{}, 1)
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		if !k.Continued() {
			return k.Reply(k.Frame)
		}
		r := k.Request()
		if _, err := io.ReadFull(r, make([]byte, DefaultMaxFrame)); err != nil {
			return err
		}
		taken <- struct{}{}
		_, err := io.ReadAll(r)
		return err
	})
	client := channelClient(t, s.endpoint)
	if _, err := client.ExchangeFrame([]byte("open")); err != nil {
		t.Fatal(err)
	}
	channels.mu.Lock()
	ch := channels.open[client.poolKey()]
	channels.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	// The cancel lands after the first part, as the second's write begins.
	beforePartWrite = func(first bool) {
		if !first {
			<-taken
			cancel()
		}
	}
	t.Cleanup(func() { beforePartWrite = nil })
	_, err := client.ExchangeFrameContext(ctx, patterned(2*int(DefaultMaxFrame)+1))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	channels.mu.Lock()
	now := channels.open[client.poolKey()]
	channels.mu.Unlock()
	if now != ch {
		t.Fatal("a cancel with nothing partial on the wire ended the channel")
	}
	if reply, err := client.ExchangeFrame([]byte("next")); err != nil || string(reply) != "next" {
		t.Fatalf("the channel's next call: %q, %v", reply, err)
	}
}

// A handler that works longer than the stalled-I/O limit between its reads
// keeps its call: each read of a part has its own clock, and the call's
// WaitContext stays open.
func TestContinuedRequestHandlerWorksBetweenReads(t *testing.T) {
	defer SetIOIdle(200 * time.Millisecond)()
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		wait := k.WaitContext()
		r := k.Request()
		buf := make([]byte, DefaultMaxFrame)
		total := 0
		for {
			n, err := io.ReadFull(r, buf)
			total += n
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) && n > 0 {
				break
			}
			if err != nil {
				return err
			}
			// Work on the piece: longer than the stalled-I/O limit.
			time.Sleep(pieceWork)
			if wait.Err() != nil {
				return k.Reply([]byte("wait ended"))
			}
		}
		if wait.Err() != nil {
			return k.Reply([]byte("wait ended"))
		}
		return k.Reply(fmt.Appendf(nil, "%d", total))
	})
	client := channelClient(t, s.endpoint)
	frame := patterned(3*int(DefaultMaxFrame) + 7)
	reply, err := client.ExchangeFrame(frame)
	if err != nil || string(reply) != fmt.Sprint(len(frame)) {
		t.Fatalf("got %q, %v; want %d bytes read", reply, err, len(frame))
	}
}

// A receiver watches each call for its caller's end (WaitContext) while its
// handler reads the parts, as the inference host does. Requests of several
// parts, several at once on one channel and on fresh ones, each cross at
// once: the watch never takes the wakeup of the next part, which left the
// handler waiting for its stalled-I/O limit and then failing with an i/o
// timeout (seen on 30 December for a process's first requests in parts).
func TestContinuedRequestsBesideAWaitingWatchAreNotHeld(t *testing.T) {
	defer SetIOIdle(30 * time.Second)()
	s := servePartsWith(t, SessionOptions{ContinuedRequests: true}, true, func(k *FramedCall) error {
		k.WaitContext()
		return digestReply(k)
	})
	frame := patterned(6 * int(DefaultMaxFrame))
	want := wantDigest(frame, true)
	for round := range 3 {
		clients := []FrameClient{channelClient(t, s.endpoint)}
		if round > 0 {
			// The same channel again, and requests at once.
			clients = append(clients, clients[0], clients[0], clients[0])
		}
		var wg sync.WaitGroup
		for i, client := range clients {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				reply, err := client.ExchangeFrame(frame)
				if took := time.Since(start); err != nil || string(reply) != want || took > 10*time.Second {
					t.Errorf("round %d, request %d: %q after %v: %v", round, i, reply, took, err)
				}
			}()
		}
		wg.Wait()
	}
}

// quietWindow is how long a test lets a large request run before it checks
// that nothing ended or before it cancels mid-write: long enough for several
// parts to travel on a loaded machine.
const quietWindow = 300 * time.Millisecond

const (
	// drippedAge is the session age of the dripped-request test, and
	// pastDrippedAge the pause between its parts, twice that age.
	drippedAge     = 300 * time.Millisecond
	pastDrippedAge = 600 * time.Millisecond
	// lateInterrupt delays the interrupt past the deadline check, as a
	// cancel landing between the deadline and the watch does.
	lateInterrupt = 100 * time.Millisecond
	// pieceWork is how long the handler works on each piece: longer than
	// the stalled-I/O limit the session uses in that test.
	pieceWork = 500 * time.Millisecond
)
