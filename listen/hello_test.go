package listen

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// timedProbe builds a frame naming the remaining milliseconds the transport
// handed it, so the echo shows what was sent.
func timedProbe(ms int64) ([]byte, error) { return []byte("timed:" + strconv.FormatInt(ms, 10)), nil }

func remainingSent(t *testing.T, reply []byte) int64 {
	t.Helper()
	text, ok := strings.CutPrefix(string(reply), "timed:")
	if !ok {
		t.Fatalf("the server read %q, want a timed frame", reply)
	}
	ms, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// IPC-S6: a server that advertises timeout_ms in its hello answer receives
// the frame built with the call's remaining time, on a fresh connection and
// on the pooled one after it.
func TestHelloCarriesRemainingTimeToAnAdvertisingServer(t *testing.T) {
	s := serveSessions(t, SessionOptions{Capabilities: CapabilityTimeout}, framingNeed, echo)
	client := FrameClient{Endpoint: s.endpoint, Timeout: 3 * time.Second, Sessions: true, noChannel: true}
	for i := 0; i < 3; i++ {
		reply, err := client.ExchangeFrameTimed([]byte("plain"), timedProbe)
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if ms := remainingSent(t, reply); ms <= 0 || ms > 3000 {
			t.Fatalf("exchange %d carried %d ms, want the call's remaining part of 3000", i, ms)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second) // product wait: the caller's deadline the frame carries
	defer cancel()
	reply, err := client.ExchangeFrameTimedContext(ctx, []byte("plain"), timedProbe)
	if err != nil {
		t.Fatal(err)
	}
	if ms := remainingSent(t, reply); ms <= 0 || ms > 1000 {
		t.Fatalf("a call under a one-second context carried %d ms", ms)
	}
	if got := s.physical.accepted.Load(); got != 1 {
		t.Fatalf("%d connections carried four calls, want 1", got)
	}
}

// IPC-A1: the remaining time a call sends is rounded up to whole
// milliseconds, so a server that ends an unanswered call at that deadline
// ends it no earlier than the caller's own. The caller reads its deadline
// whether its own timer or the server's close comes first.
func TestServerDeadlineFromTimeoutNeverPrecedesTheCallers(t *testing.T) {
	ends := make(chan time.Time, 1)
	s := serveSessions(t, SessionOptions{Capabilities: CapabilityTimeout}, framingNeed, func(k *FramedCall) error {
		text, _ := strings.CutPrefix(string(k.Frame), "timed:")
		ms, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return err
		}
		end := time.Now().Add(time.Duration(ms) * time.Millisecond)
		ends <- end
		wait, cancel := context.WithDeadline(k.WaitContext(), end)
		defer cancel()
		<-wait.Done()
		return nil // no reply: the session ends with the call
	})
	client := FrameClient{Endpoint: s.endpoint, Sessions: true, noChannel: true}
	for i := range 10 {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond) // product wait: the caller's deadline under test
		deadline, _ := ctx.Deadline()
		sent := false
		_, err := client.ExchangeFrameTimedContext(ctx, []byte("plain"), func(ms int64) ([]byte, error) {
			sent = true
			return timedProbe(ms)
		})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("call %d ended with %v, want its deadline", i, err)
		}
		if !sent {
			continue // the deadline passed before the frame was built
		}
		select {
		case end := <-ends:
			if end.Before(deadline) {
				t.Fatalf("call %d: the server's deadline came %v before the caller's", i, deadline.Sub(end))
			}
		case <-t.Context().Done():
		}
	}
}

// A server that answers the hello without the capability is sent the frame
// as the caller built it.
func TestHelloWithoutTheCapabilitySendsThePlainFrame(t *testing.T) {
	s := serveSessions(t, SessionOptions{PlainFrames: true}, framingNeed, echo)
	client := FrameClient{Endpoint: s.endpoint, Timeout: 2 * time.Second, Sessions: true, noChannel: true}
	for i := 0; i < 2; i++ {
		reply, err := client.ExchangeFrameTimed([]byte("plain"), timedProbe)
		if err != nil || string(reply) != "plain" {
			t.Fatalf("exchange %d: %q %v", i, reply, err)
		}
	}
	if got := s.physical.accepted.Load(); got != 1 {
		t.Fatalf("%d connections, want 1", got)
	}
}

// A connection served once answers the hello as single-exchange with no
// capabilities, and serves the plain exchange that follows.
func TestHelloToASingleExchangeServerSendsOnePlainExchange(t *testing.T) {
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	physical := &countingListener{Listener: inner}
	defer physical.Close()
	go func() {
		for {
			c, err := physical.Accept()
			if err != nil {
				return
			}
			go func() {
				k, err := ReceiveFramed(context.Background(), c, framingNeed, 0)
				if err != nil {
					return
				}
				defer k.Close()
				k.Reply(k.Frame)
			}()
		}
	}()
	client := FrameClient{Endpoint: endpoint, Timeout: 2 * time.Second, Sessions: true, noChannel: true}
	for i := 0; i < 2; i++ {
		reply, err := client.ExchangeFrameTimed([]byte("plain"), timedProbe)
		if err != nil || string(reply) != "plain" {
			t.Fatalf("exchange %d: %q %v", i, reply, err)
		}
	}
	if got := physical.accepted.Load(); got != 2 {
		t.Fatalf("%d connections, want one per call", got)
	}
}

// An older session listener accepts the hello word as a session request, then
// refuses the ceiling length before reading any body.
func serveOlderGoSession(t *testing.T, openings chan<- uint32, reply func([]byte) ([]byte, bool)) (string, *countingListener, <-chan []byte) {
	t.Helper()
	endpoint := framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	physical := &countingListener{Listener: inner}
	t.Cleanup(func() { physical.Close() })
	dispatched := make(chan []byte, 8)
	go func() {
		for {
			c, err := physical.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.(deadlineConn).SetDeadline(time.Now().Add(2 * time.Second))
				header, _, err := readUint32(c)
				if err == nil && openings != nil {
					openings <- header
				}
				if err != nil || header&sessionFlag == 0 {
					return
				}
				// The older server: accept, then refuse a declared length
				// above its limit before reading a body.
				if writeUint32(c, sessionAccept) != nil {
					return
				}
				for {
					length := header & lengthMask
					if length > DefaultMaxFrame {
						return
					}
					body := make([]byte, length)
					if _, err := io.ReadFull(c, body); err != nil {
						return
					}
					dispatched <- body
					answer, keep := reply(body)
					response := uint32(len(answer))
					if keep {
						response |= sessionFlag
					}
					if writeHeaded(c, response, answer) != nil {
						return
					}
					if !keep {
						waitFrameEOF(c)
						return
					}
					if header, _, err = readUint32(c); err != nil || header&sessionFlag == 0 {
						return
					}
				}
			}()
		}
	}()
	return endpoint, physical, dispatched
}

func TestHelloToAnOlderServerOpensAPlainSession(t *testing.T) {
	endpoint, physical, dispatched := serveOlderGoSession(t, nil, func(frame []byte) ([]byte, bool) { return frame, true })
	client := FrameClient{Endpoint: endpoint, Timeout: 2 * time.Second, Sessions: true, noChannel: true}
	for i := 0; i < 2; i++ {
		reply, err := client.ExchangeFrameTimed([]byte("plain"), timedProbe)
		if err != nil || string(reply) != "plain" {
			t.Fatalf("exchange %d: %q %v", i, reply, err)
		}
		if got := <-dispatched; string(got) != "plain" {
			t.Fatalf("the older server dispatched %q", got)
		}
	}
	if len(dispatched) != 0 {
		t.Fatalf("the older server dispatched the hello")
	}
	if got := physical.accepted.Load(); got != 2 {
		t.Fatalf("%d connections, want the hello's and one plain session", got)
	}
}

// The C cache lasts thirty seconds. Allow fifteen more for the three brief
// exchanges and for the owned probe to start and exit.
const legacyRustProbeBudget = 45 * time.Second

func TestNativeRustTimedCallToUnknownOlderServer(t *testing.T) {
	probe := os.Getenv("OA_RUST_TIMED_FACADE_PROBE")
	if probe == "" {
		t.Skip("set OA_RUST_TIMED_FACADE_PROBE to the staged Rust service consumer")
	}
	if !filepath.IsAbs(probe) {
		t.Fatal("OA_RUST_TIMED_FACADE_PROBE must be an absolute path")
	}
	const description = `{"version":1,"service":"abstraction.facade/endpoint@1","method":"Describe","ok":true,"payload":{"value":{"outcome":"described","program":"fixture","version":"1","services":[]}}}`
	openings := make(chan uint32, 8)
	endpoint, physical, dispatched := serveOlderGoSession(t, openings, func([]byte) ([]byte, bool) {
		// Close after every reply so the cache is observed on new connections.
		return []byte(description), false
	})
	ctx, cancel := context.WithTimeout(t.Context(), legacyRustProbeBudget)
	defer cancel()
	cmd := exec.CommandContext(ctx, probe, "timed-legacy", endpoint)
	cmd.Dir = t.TempDir()
	plain, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Rust typed call: %v: %s", err, plain)
	}
	plainHeader := sessionFlag | uint32(len(plain))
	want := []uint32{sessionHello, plainHeader, plainHeader, sessionHello, plainHeader}
	if got := physical.accepted.Load(); got != int32(len(want)) {
		t.Fatalf("accepted %d connections, want %d", got, len(want))
	}
	for i, header := range want {
		select {
		case got := <-openings:
			if got != header {
				t.Fatalf("connection %d opened with 0x%08x, want 0x%08x", i+1, got, header)
			}
		default:
			t.Fatalf("missing observed header on connection %d", i+1)
		}
	}
	for i := 1; i <= 3; i++ {
		select {
		case got := <-dispatched:
			if !bytes.Equal(got, plain) {
				t.Fatalf("call %d sent %q, want original generated frame %q", i, got, plain)
			}
		default:
			t.Fatalf("call %d did not dispatch", i)
		}
	}
	if len(dispatched) != 0 {
		t.Fatal("the older peer dispatched more than three requests")
	}
	t.Log("plain generated frames on all three calls, no hello at 29 seconds, new hello after expiry")
}

// A listener at its session bound declines the hello with its capabilities;
// the call is then one plain exchange that still carries its remaining time.
func TestADeclinedHelloCarriesRemainingTimeInOnePlainExchange(t *testing.T) {
	release := make(chan struct{})
	s := serveSessions(t, SessionOptions{MaxSessions: 1, Capabilities: CapabilityTimeout}, framingNeed, func(k *FramedCall) error {
		if string(k.Frame) == "hold" {
			<-release
		}
		return k.Reply(k.Frame)
	})
	holder := FrameClient{Endpoint: s.endpoint, Timeout: 5 * time.Second, Sessions: true, noChannel: true}
	held := make(chan error, 1)
	go func() {
		_, err := holder.ExchangeFrameTimed([]byte("hold"), func(int64) ([]byte, error) { return []byte("hold"), nil })
		held <- err
	}()
	<-s.frames // the one session is busy with the held call
	other := FrameClient{Endpoint: s.endpoint, Timeout: 3 * time.Second, Sessions: true, noChannel: true}
	reply, err := other.ExchangeFrameTimed([]byte("plain"), timedProbe)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if ms := remainingSent(t, reply); ms <= 0 || ms > 3000 {
		t.Fatalf("the declined call carried %d ms", ms)
	}
	if err := <-held; err != nil {
		t.Fatal(err)
	}
}

// Every listener answers the timeout capability unless it marks its frames
// plain: a caller's 20 s limit reaches the handler, and a plain listener's
// caller sends none.
func TestEveryListenerCarriesTheCallersLimit(t *testing.T) {
	for _, c := range []struct {
		name  string
		opts  SessionOptions
		carry bool
	}{
		{"default", SessionOptions{}, true},
		{"bounded", SessionOptions{MaxSessions: 32}, true},
		{"explicit", SessionOptions{Capabilities: CapabilityTimeout}, true},
		{"plain", SessionOptions{PlainFrames: true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := serveSessions(t, c.opts, framingNeed, echo)
			client := FrameClient{Endpoint: s.endpoint, Sessions: true, noChannel: true}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second) // product wait: the caller's limit the frame carries
			defer cancel()
			reply, err := client.ExchangeFrameTimedContext(ctx, []byte("plain"), timedProbe)
			if err != nil {
				t.Fatal(err)
			}
			if !c.carry {
				if string(reply) != "plain" {
					t.Fatalf("a plain listener's caller sent %q", reply)
				}
				return
			}
			if ms := remainingSent(t, reply); ms <= 19000 || ms > 20000 {
				t.Fatalf("the handler saw %d ms of the caller's 20 s", ms)
			}
		})
	}
}
