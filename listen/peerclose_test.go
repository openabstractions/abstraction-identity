package listen

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// peerCloseRuns is how many calls each peer-close case makes. A Windows
// AF_UNIX receive can miss a close that arrives as it is posted, about once
// in a few hundred calls; a missed close ends the call at its deadline.
const peerCloseRuns = 400

// peerCloseBudget bounds one call. A close that is seen ends the call in
// milliseconds; only a missed close waits the whole budget.
const peerCloseBudget = 10 * time.Second

// An engine-style AF_UNIX receiver reads a request and closes the connection
// without answering. A custom-Dialer caller sees that close at once: the
// one-way call succeeds and the exchange fails with the end of the stream,
// each long before the call's deadline (IPC-F3).
func TestCustomDialerSeesPeerClose(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "peer.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// The accept loop holds the group, so each Add it makes for a
	// connection comes while the count is above zero. The listener closes
	// first and ends the loop; Wait then waits for the loop and its
	// connections.
	var served sync.WaitGroup
	defer served.Wait()
	defer l.Close()
	served.Add(1)
	go func() {
		defer served.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			served.Add(1)
			go func() {
				defer served.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Minute))
				var h [4]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				body := make([]byte, int(h[3]))
				io.ReadFull(c, body)
			}()
		}
	}()
	client := FrameClient{Endpoint: path, Timeout: peerCloseBudget,
		Dialer: func(ctx context.Context, path string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}
	for _, oneWay := range []bool{true, false} {
		var missed atomic.Int32
		var other []error
		var mu sync.Mutex
		for i := 0; i < peerCloseRuns; i++ {
			var err error
			if oneWay {
				err = client.WriteFrameContext(context.Background(), []byte("request"))
			} else {
				_, err = client.ExchangeFrameContext(context.Background(), []byte("request"))
			}
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				missed.Add(1)
			case oneWay && err == nil, !oneWay && errors.Is(err, io.EOF):
			default:
				mu.Lock()
				other = append(other, err)
				mu.Unlock()
			}
		}
		if n := missed.Load(); n != 0 || len(other) != 0 {
			t.Errorf("oneWay=%v: %d of %d calls missed the receiver's close; other outcomes %v", oneWay, n, peerCloseRuns, other)
		}
	}
}

// A caller that sends a frame and closes at once ends the handler's
// WaitContext, on the platform's own listener, every time. The caller closes
// once its connection is accepted: a pipe client gone before acceptance
// never becomes a call.
func TestCallerCloseEndsWaitContext(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	missed := 0
	for i := 0; i < peerCloseRuns; i++ {
		accepted, sent := make(chan struct{}), make(chan error, 1)
		go func() {
			c, err := Dial(endpoint)
			if err == nil {
				err = writeFrame(c, []byte("wait"), 16)
				<-accepted
				c.Close()
			}
			sent <- err
		}()
		got := make(chan Conn, 1)
		go func() {
			if c, err := l.Accept(); err == nil {
				got <- c
			}
		}()
		var c Conn
		select {
		case c = <-got:
		case err := <-sent:
			t.Fatal("call", i, "was not sent:", err)
		case <-time.After(peerCloseBudget):
			t.Fatal("call", i, "was not accepted")
		}
		close(accepted)
		k, err := ReceiveFramed(context.Background(), c, framingNeed, 16)
		if err != nil {
			t.Fatal("call", i, err)
		}
		select {
		case <-k.WaitContext().Done():
		case <-time.After(peerCloseBudget):
			missed++
		}
		k.Close()
		if err := <-sent; err != nil {
			t.Fatal("call", i, err)
		}
	}
	if missed != 0 {
		t.Errorf("%d of %d caller closes did not end WaitContext", missed, peerCloseRuns)
	}
}
