package listen

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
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

func TestUnstatedEndpointIsRefusedInTheClient(t *testing.T) {
	s := serveLarge(t, SessionOptions{Capabilities: CapabilityTimeout}, DefaultFrameTimeout)
	client := channelClient(t, s.endpoint)
	// A size the caller did not choose leaves the endpoint's answer in charge.
	for _, c := range []FrameClient{client, client.WithDefaults(0, DefaultMaxFrame)} {
		if _, err := c.ExchangeFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("exchange: %v", err)
		}
		if err := c.WriteFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("one-way: %v", err)
		}
	}
	if got := s.witness.bytes.Load(); got != 4 {
		t.Fatalf("the endpoint read %d bytes, want the 4 of the channel opening", got)
	}
	mustDigest(t, client, largeFrame(0, mib))
}

func TestEndpointThatPredatesTheAnswerIsRefusedInTheClient(t *testing.T) {
	endpoint, _, dispatched := serveOlderGoSession(t, nil, func(b []byte) ([]byte, bool) { return b, true })
	client := channelClient(t, endpoint)
	if _, err := client.ExchangeFrame(make([]byte, mib+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	if len(dispatched) != 0 {
		t.Fatal("the older endpoint dispatched a request")
	}
}

func TestStatedSizeBorders(t *testing.T) {
	const stated = 4 * mib
	table := NewRequestTable()
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxRequest: stated, Requests: table}, DefaultFrameTimeout)
	client := channelClient(t, s.endpoint)
	for _, n := range []int{mib - 1, mib, mib + 1, stated - 1, stated} {
		mustDigest(t, client, largeFrame(0, n))
	}
	waitHeld(t, table, 0)
	calls := s.calls.Load()
	if _, err := client.ExchangeFrame(make([]byte, stated+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	own := client
	own.MaxFrame = 2 * mib
	mustDigest(t, own, largeFrame(0, 2*mib))
	if _, err := own.ExchangeFrame(make([]byte, 2*mib+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("over the caller's own maximum: %v", err)
	}
	if got := s.calls.Load(); got != calls+1 {
		t.Fatalf("%d calls reached the handler, want 1", got-calls)
	}
	// A client that sends past the answer gets the receiver's own refusal,
	// and the channel carries its next call.
	c := rawOpen(t, s.endpoint, channelOpen, sessionAccept|helloAnswered|22<<uint32(framing.CapabilityRequestShift))
	rawWrite(t, c, rawCall(1, stated+1), make([]byte, stated+1), rawCall(2, 1), []byte{7})
	rawExpect(t, c, words32(callRefused, 1, reasonTooLarge))
	rawExpect(t, c, append(words32(sessionFlag|32, 2), digest([]byte{7})...))
	if table.bytesHeld() != 0 {
		t.Fatal("a refused request was counted")
	}
}

func TestBusyRefusesOneCallAndKeepsTheChannel(t *testing.T) {
	table := newRequestTable(4*mib, 8*mib)
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxRequest: 4 * mib, Requests: table}, DefaultFrameTimeout)
	client := channelClient(t, s.endpoint)
	results := make(chan error, 2)
	send := func(frame []byte) {
		reply, err := client.ExchangeFrame(frame)
		if err == nil && !bytes.Equal(reply, digest(frame)) {
			err = errors.New("wrong reply")
		}
		results <- err
	}
	go send([]byte("h: an answer that stays open"))
	<-s.held
	go send(largeFrame(holdByte, 3*mib))
	<-s.held
	calls := s.calls.Load()
	if _, err := client.ExchangeFrame(largeFrame(0, 2*mib)); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("over the caller's share: %v", err)
	}
	if err := client.WriteFrame(largeFrame(0, 2*mib)); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("one-way over the caller's share: %v", err)
	}
	if s.calls.Load() != calls {
		t.Fatal("a refused request reached the handler")
	}
	mustDigest(t, client, largeFrame(0, mib))
	close(s.let)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("an open call beside the refusal: %v", err)
		}
	}
	waitHeld(t, table, 0)
	mustDigest(t, client, largeFrame(0, 4*mib))
	if got := s.physical.accepted.Load(); got != 1 {
		t.Fatalf("%d connections, want the one channel throughout", got)
	}
}

func TestKeptRequestIsCountedUntilItsRelease(t *testing.T) {
	table := newRequestTable(4*mib, 8*mib)
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxRequest: 4 * mib, Requests: table}, DefaultFrameTimeout)
	client := channelClient(t, s.endpoint)
	done := make(chan error, 1)
	go func() { _, err := client.ExchangeFrame(largeFrame(holdByte, 3*mib)); done <- err }()
	release := (<-s.held).KeepRequest()
	close(s.let)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// A later call on the channel runs after the kept call's reply.
	if _, err := client.ExchangeFrame(largeFrame(0, 2*mib)); !errors.Is(err, ErrRequestBusy) {
		t.Fatalf("the kept request is not counted: %v", err)
	}
	release()
	release()
	waitHeld(t, table, 0)
	mustDigest(t, client, largeFrame(0, 4*mib))
}

const (
	requestHelperEndpoint = "OA_TEST_REQUEST_ENDPOINT"
	requestHelperBytes    = 3 * mib
)

func TestRequestShareHelper(t *testing.T) {
	endpoint := os.Getenv(requestHelperEndpoint)
	if endpoint == "" {
		t.Skip("run by TestOneProgramSharesOneCount")
	}
	if _, err := (FrameClient{Endpoint: endpoint}).ExchangeFrameContext(t.Context(), largeFrame(holdByte, requestHelperBytes)); err != nil {
		t.Fatal(err)
	}
}

func TestOneProgramSharesOneCount(t *testing.T) {
	table := newRequestTable(4*mib, 64*mib)
	opts := SessionOptions{PlainFrames: true, MaxRequest: 4 * mib, Requests: table}
	s := serveLarge(t, opts, time.Until(testEnd(t)))
	other := serveLarge(t, opts, DefaultFrameTimeout)
	helper := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRequestShareHelper$")
	helper.Env = append(os.Environ(), requestHelperEndpoint+"="+s.endpoint)
	var out bytes.Buffer
	helper.Stdout, helper.Stderr = &out, &out
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- helper.Wait() }()
	select {
	case k := <-s.held:
		peer, err := k.Peer()
		if err != nil {
			t.Fatal(err)
		}
		if p, err := peer.Process.AtLeast(identity.ProofPID); err != nil || p.PID == os.Getpid() {
			t.Fatalf("the held request came from this process: %v", err)
		}
	case err := <-ended:
		t.Fatalf("helper: %v\n%s", err, out.String())
	}
	// Two more connections, and an endpoint that shares the table.
	for _, endpoint := range []string{s.endpoint, s.endpoint, other.endpoint} {
		c := rawOpen(t, endpoint, channelOpen, sessionAccept|helloAnswered|22<<uint32(framing.CapabilityRequestShift))
		rawWrite(t, c, rawCall(1, 2*mib), make([]byte, 2*mib))
		rawExpect(t, c, words32(callRefused, 1, reasonBusy))
	}
	close(s.let)
	if err := <-ended; err != nil {
		t.Fatalf("helper: %v\n%s", err, out.String())
	}
	waitHeld(t, table, 0)
	mustDigest(t, channelClient(t, s.endpoint), largeFrame(0, 4*mib))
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
	first := take(a, int64(MaxRequestFrame), nil)
	take(a, int64(MaxRequestFrame), nil)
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
	take(c, int64(MaxRequestFrame), nil)
	take(a, mib+1, ErrRequestBusy)
}

func TestDeclaredBodyThatNeverArrives(t *testing.T) {
	for _, form := range []struct {
		name          string
		open, request uint32
		id            bool
	}{
		{"channel", channelOpen, sessionFlag | MaxRequestFrame, true},
		{"session", sessionHello, sessionFlag | MaxRequestFrame, false},
	} {
		for _, gone := range []bool{false, true} {
			name := form.name + "/stall"
			if gone {
				name = form.name + "/disconnect"
			}
			t.Run(name, func(t *testing.T) {
				table := NewRequestTable()
				budget := DefaultFrameTimeout / 10
				if gone {
					budget = time.Until(testEnd(t))
				}
				s := serveLarge(t, SessionOptions{PlainFrames: true, MaxRequest: MaxRequestFrame, Requests: table}, budget)
				c := rawOpen(t, s.endpoint, form.open, sessionAccept|helloAnswered|uint32(26)<<uint32(framing.CapabilityRequestShift))
				head := words32(form.request)
				if form.id {
					head = append(head, words32(1)...)
				}
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				rawWrite(t, c, head)
				if gone {
					waitHeld(t, table, int64(MaxRequestFrame))
					rawWrite(t, c, make([]byte, 100))
					c.Close()
				}
				err := <-s.received
				runtime.ReadMemStats(&after)
				if gone && !errors.Is(err, io.ErrUnexpectedEOF) || !gone && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("received: %v", err)
				}
				if took := time.Since(start); !gone && took > 4*budget {
					t.Fatalf("the stall ended after %v, budget %v", took, budget)
				}
				// One step, and the small buffers of the connection.
				if got := after.TotalAlloc - before.TotalAlloc; got > requestStep+requestStep/2 {
					t.Fatalf("a body that never arrived allocated %d bytes", got)
				}
				if held := table.bytesHeld(); held != 0 {
					t.Fatalf("%d bytes stay counted", held)
				}
				if s.calls.Load() != 0 {
					t.Fatal("the handler ran")
				}
			})
		}
	}
}

func TestReadGrowingNeverExceedsTwiceWhatArrived(t *testing.T) {
	for _, n := range []int{0, 1, mib - 1, mib, mib + 1, 3 * mib, 5*mib + 7} {
		want := largeFrame(1, n+1)[:n]
		got, err := readGrowing(bytes.NewReader(want), uint32(n))
		if err != nil || !bytes.Equal(got, want) || cap(got) > max(n, 1) {
			t.Fatalf("%d bytes: got %d, cap %d, %v", n, len(got), cap(got), err)
		}
		if n > 0 {
			if _, err := readGrowing(bytes.NewReader(want[:n-1]), uint32(n)); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%d bytes truncated: %v", n, err)
			}
		}
	}
}

// A call whose context ends keeps its count until its handler closes it.
func TestCancelledExchangeStaysCountedUntilClose(t *testing.T) {
	table := NewRequestTable()
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxSessions: 1, MaxRequest: 4 * mib, Requests: table}, DefaultFrameTimeout/10)
	busy := channelClient(t, s.endpoint)
	go busy.ExchangeFrame([]byte("h"))
	<-s.held
	// The session is taken: the endpoint declines and states its size, and
	// this connection carries one plain exchange.
	c := rawOpen(t, s.endpoint, channelOpen, helloAnswered|22<<uint32(framing.CapabilityRequestShift))
	rawWrite(t, c, words32(2*mib), largeFrame(holdByte, 2*mib))
	k := <-s.held
	<-k.ctx.Done()
	if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
		t.Fatal("the cancelled exchange answered")
	}
	if got := table.bytesHeld(); got != 2*mib {
		t.Fatalf("a running handler's request counts %d bytes", got)
	}
	close(s.let)
	waitHeld(t, table, 0)
}

func TestDeclinedChannelCarriesOneLargeExchange(t *testing.T) {
	table := newRequestTable(3*mib, 8*mib)
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxSessions: 1, MaxRequest: 4 * mib, Requests: table}, DefaultFrameTimeout)
	busy := rawOpen(t, s.endpoint, channelOpen, sessionAccept|helloAnswered|22<<uint32(framing.CapabilityRequestShift))
	rawWrite(t, busy, rawCall(1, 1), []byte{holdByte})
	<-s.held
	client := channelClient(t, s.endpoint)
	var wg sync.WaitGroup
	for range 4 {
		// Each is at most the caller's share alone, so some read busy.
		wg.Go(func() {
			if _, err := client.ExchangeFrame(largeFrame(0, 2*mib)); err != nil && !errors.Is(err, ErrRequestBusy) {
				t.Errorf("declined channel: %v", err)
			}
		})
	}
	wg.Wait()
	waitHeld(t, table, 0)
	mustDigest(t, client, largeFrame(0, 3*mib))
	if _, err := client.ExchangeFrame(largeFrame(0, 3*mib+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("over the share: %v", err)
	}
	if _, err := client.ExchangeFrame(make([]byte, 4*mib+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("over the stated size: %v", err)
	}
	close(s.let)
}

func TestKeptSessionFollowsTheStatedSize(t *testing.T) {
	skipUnsignedXPC(t)
	table := newRequestTable(3*mib, 8*mib)
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxRequest: 4 * mib, Requests: table}, DefaultFrameTimeout)
	server := currentServerExpectation(t)
	session, err := (FrameClient{Endpoint: s.endpoint, Server: &server}).OpenSession(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, n := range []int{3 * mib, 1, 3 * mib} {
		frame := largeFrame(0, n)
		if reply, err := session.ExchangeFrame(frame); err != nil || !bytes.Equal(reply, digest(frame)) {
			t.Fatalf("%d bytes: %v", n, err)
		}
		waitHeld(t, table, 0)
	}
	if _, err := session.ExchangeFrame(make([]byte, 4*mib+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	if _, err := session.ExchangeFrame(largeFrame(0, 3*mib+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
}

// Bytes an older client sends get the bytes an older receiver answers, apart
// from the capability bits that client ignores.
func TestOldClientBytesAreServedUnchanged(t *testing.T) {
	s := serveLarge(t, SessionOptions{PlainFrames: true, MaxRequest: MaxRequestFrame}, DefaultFrameTimeout)
	reply := digest([]byte("old"))
	plain := rawDial(t, s.endpoint)
	rawWrite(t, plain, words32(3), []byte("old"))
	rawExpect(t, plain, append(words32(32), reply...))

	session := rawOpen(t, s.endpoint, sessionFlag|3, sessionAccept)
	rawWrite(t, session, []byte("old"))
	rawExpect(t, session, append(words32(sessionFlag|32), reply...))

	channel := rawOpen(t, s.endpoint, channelOpen, sessionAccept|helloAnswered|uint32(26)<<uint32(framing.CapabilityRequestShift))
	rawWrite(t, channel, rawCall(1, 3), []byte("old"))
	rawExpect(t, channel, append(words32(sessionFlag|32, 1), reply...))

	// A client that never read the answer keeps the default maximum, and the
	// connection ends without a control it would not know.
	large := rawDial(t, s.endpoint)
	rawWrite(t, large, words32(mib+1))
	if n, err := io.Copy(io.Discard, large); n != 0 {
		t.Fatalf("an older client was sent %d bytes, %v", n, err)
	}
}

func TestRequestCapabilityValues(t *testing.T) {
	shift := uint32(framing.CapabilityRequestShift)
	for max, n := range map[uint32]uint32{0: 0, 1: 0, mib: 0, mib + 1: 0, 2*mib - 1: 0, 2 * mib: 21, 4*mib - 1: 21,
		MaxRequestFrame - 1: 25, MaxRequestFrame: 26, MaxRequestFrame + 1: 26, ^uint32(0): 26} {
		if got := requestCapability(max); got != n<<shift {
			t.Errorf("stating %d gives %#x, want N=%d", max, got, n)
		}
	}
	for n := uint32(0); n < 32; n++ {
		want := uint32(0)
		switch {
		case n >= 30:
			want = maxChannelFrame - 1
		case n > 20:
			want = 1 << n
		case n > 0:
			want = DefaultMaxFrame
		}
		// Neighbouring capability bits change nothing.
		for _, other := range []uint32{0, capabilityMask &^ capabilityRequestMask} {
			if got := statedRequest(n<<shift | other); got != want {
				t.Errorf("N=%d beside %#x reads %d, want %d", n, other, got, want)
			}
		}
	}
	// The option is the one way to state a size.
	l := Sessions(&testMessageListener{closed: make(chan struct{})}, SessionOptions{Capabilities: capabilityMask})
	defer l.Close()
	if got := l.(*sessionListener).opts; got.Capabilities&capabilityRequestMask != 0 || got.Requests != nil {
		t.Errorf("capabilities state a size without MaxRequest: %#x", got.Capabilities)
	}
}

func TestClientFollowsAnyStatedValue(t *testing.T) {
	for n, want := range map[uint32]error{1: ErrFrameTooLarge, 20: ErrFrameTooLarge, 21: nil, 31: nil} {
		endpoint := framedEndpoint(t)
		l, err := Listen(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var h [8]byte
			if _, err := io.ReadFull(c, h[:4]); err != nil {
				return
			}
			c.Write(words32(sessionAccept | helloAnswered | n<<uint32(framing.CapabilityRequestShift)))
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(h[:4])&lengthMask))
			c.Write(words32(sessionFlag, binary.BigEndian.Uint32(h[4:])))
			io.Copy(io.Discard, c)
		}()
		client := channelClient(t, endpoint)
		if _, err := client.ExchangeFrame(make([]byte, mib+1)); !errors.Is(err, want) {
			t.Errorf("N=%d: %v, want %v", n, err, want)
		}
		closeChannels()
		l.Close()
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
	l := Sessions(inner, SessionOptions{PlainFrames: true, MaxRequest: 4 * mib, Requests: table})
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
			"over the stated size": {make([]byte, 4*mib+1), true},
			"refused by weight":    {[]byte{33}, true},
			"a reply too large":    {[]byte{1}, false},
		} {
			_, err := client.ExchangeFrameContext(t.Context(), c.frame)
			if !errors.Is(err, ErrFrameTooLarge) || errors.Is(err, ErrRequestNotSent) != c.notSent {
				t.Errorf("sessions=%v %s: %v", sessions, name, err)
			}
		}
	}
}
