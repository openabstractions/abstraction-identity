package listen

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// pastOldBudget is a handler time one second past ipc_default_call_budget_ms,
// the whole-call limit receivers used to apply.
const pastOldBudget = DefaultFrameTimeout + time.Second

// testIdle is the stall limit these tests set: far below the handler's four
// times it, and far above a local pipe's byte latency.
const testIdle = 100 * time.Millisecond

// slowHandler is four times testIdle.
const slowHandler = 4 * testIdle

// receiveOne serves one single exchange on l with handle, and reports the
// receive or reply error.
func receiveOne(l Listener, handle func(*FramedCall) []byte) <-chan error {
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		k, err := ReceiveFramed(context.Background(), c, identity.Need{}, 1<<20)
		if err != nil {
			done <- err
			return
		}
		defer k.Close()
		done <- k.Reply(handle(k))
	}()
	return done
}

// A handler that takes four times the idle limit answers a caller with no
// deadline: the receiver limits stalled I/O and never the call.
func TestHandlerOutlivesTheIdleLimit(t *testing.T) {
	idle := testIdle
	defer SetIOIdle(idle)()
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	served := receiveOne(l, func(k *FramedCall) []byte {
		select {
		case <-time.After(slowHandler):
		case <-k.WaitContext().Done():
		}
		return []byte("done")
	})
	reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrame([]byte("work"))
	if err != nil || string(reply) != "done" {
		t.Fatalf("reply %q %v", reply, err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

// A caller that sends a header and half its body, then stops, is dropped at
// the idle limit.
func TestStalledRequestIsDropped(t *testing.T) {
	idle := testIdle
	defer SetIOIdle(idle)()
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	served := receiveOne(l, func(*FramedCall) []byte { return nil })
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	conn, err := dialFramed(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], 8)
	if _, err := conn.Write(append(h[:], 1, 2, 3, 4)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-served:
		if err == nil {
			t.Fatal("a stalled request was dispatched")
		}
	case <-ctx.Done():
		t.Fatal("a stalled request held its receiver")
	}
}

// A reply the caller never reads is dropped at the idle limit, and the
// receiver's Reply returns.
func TestUnreadReplyIsDropped(t *testing.T) {
	idle := testIdle
	defer SetIOIdle(idle)()
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	big := make([]byte, 1<<20)
	served := receiveOne(l, func(*FramedCall) []byte { return big })
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	conn, err := dialFramed(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := writeFrame(conn, []byte("x"), 16); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-served:
		if err == nil {
			t.Fatal("an unread reply was reported as delivered")
		}
	case <-ctx.Done():
		t.Fatal("an unread reply held its receiver")
	}
}

// A handler that takes longer than ipc_default_call_budget_ms, the whole-call
// limit receivers used to apply, answers a caller with no deadline.
func TestHandlerOutlivesTheOldCallBudget(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	served := receiveOne(l, func(k *FramedCall) []byte {
		select {
		case <-time.After(pastOldBudget):
		case <-k.WaitContext().Done():
			return []byte("caller left")
		}
		return []byte("done")
	})
	reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrame([]byte("work"))
	if err != nil || string(reply) != "done" {
		t.Fatalf("reply %q %v", reply, err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

// A caller that closes ends its handler's context.
func TestCallerCloseEndsTheHandler(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	entered, ended := make(chan struct{}), make(chan error, 1)
	receiveOne(l, func(k *FramedCall) []byte {
		close(entered)
		select {
		case <-k.WaitContext().Done():
			ended <- nil
		case <-ctx.Done():
			ended <- ctx.Err()
		}
		return nil
	})
	call, leave := context.WithCancel(ctx)
	go func() {
		//unchecked: the caller leaves; its own error is the cut
		(FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(call, []byte("wait"))
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the handler did not start")
	}
	leave()
	if err := <-ended; err != nil {
		t.Fatal("the caller's close did not end the handler")
	}
}

// waitingCalls is more calls than a host has places.
const waitingCalls = 200

// Many calls that wait at once all run: a request that is whole and waits
// for an event holds nothing that keeps the next caller out.
func TestManyWaitingCallsRun(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	release := make(chan struct{})
	waiting := make(chan struct{}, waitingCalls)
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
				waiting <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
				}
				//unchecked: the caller's reply error shows in its own result
				k.Reply([]byte("done"))
			}()
		}
	}()
	replies := make(chan error, waitingCalls)
	for range waitingCalls {
		go func() {
			// A request refused busy, unread, is sent again, and so is one
			// macOS refuses while 128 connections wait to be accepted.
			reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("wait"))
			for (errors.Is(err, ErrRequestBusy) || errors.Is(err, syscall.ECONNREFUSED)) && ctx.Err() == nil {
				time.Sleep(5 * time.Millisecond)
				reply, err = (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(ctx, []byte("wait"))
			}
			if err == nil && string(reply) != "done" {
				err = io.ErrUnexpectedEOF
			}
			replies <- err
		}()
	}
	for range waitingCalls {
		select {
		case <-waiting:
		case err := <-replies:
			t.Fatalf("a call ended before its answer was due: %v", err)
		case <-ctx.Done():
			t.Fatal("not every waiting call ran")
		}
	}
	close(release)
	for range waitingCalls {
		if err := <-replies; err != nil {
			t.Fatal(err)
		}
	}
}

// A handler that returns long after its call ended is logged with its
// service, method and overrun.
func TestHandlerOverrunIsLogged(t *testing.T) {
	defer SetIOIdle(testIdle)()
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	k := &FramedCall{conn: nopConn{}, Frame: []byte(`{"version":1,"service":"abstraction.test/hang@1","method":"Wait"}`)}
	k.ctx, k.cancel = context.WithCancel(context.Background())
	k.watchOverrun()
	k.cancel()
	time.Sleep(slowHandler)
	k.Close()
	if line := logged.String(); !strings.Contains(line, "abstraction.test/hang@1.Wait") {
		t.Fatalf("log %q", line)
	}
}

// nopConn is a connection with nothing behind it.
type nopConn struct{}

func (nopConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (nopConn) Write(p []byte) (int, error)      { return len(p), nil }
func (nopConn) Close() error                     { return nil }
func (nopConn) Bind() (*identity.Binding, error) { return nil, identity.ErrNoBinding }

// The overrun clock starts at the caller's timeout_ms too: a handler that
// returns long after it, with its context still open, is logged.
func TestHandlerOverrunPastTimeoutIsLogged(t *testing.T) {
	defer SetIOIdle(testIdle)()
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	k := &FramedCall{conn: nopConn{}, Frame: []byte(`{"version":1,"service":"abstraction.test/hang@1","method":"Wait","timeout_ms":1}`), receivedAt: time.Now(), timeoutMs: 1, hasTimeout: true}
	k.ctx, k.cancel = context.WithCancel(context.Background())
	defer k.cancel()
	k.watchOverrun()
	time.Sleep(slowHandler)
	k.Close()
	if line := logged.String(); !strings.Contains(line, "abstraction.test/hang@1.Wait") {
		t.Fatalf("log %q", line)
	}
}
