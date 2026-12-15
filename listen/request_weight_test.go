package listen

import (
	"context"
	"errors"
	"net"
	"testing"
)

// weighedServer answers each request whose weight it could count, and reports
// what Weigh returned. A frame's first byte is its weight in MiB.
func weighedServer(t *testing.T, opts SessionOptions) (endpoint string, weighed chan error, held chan *FramedCall, let chan struct{}) {
	t.Helper()
	endpoint = framedEndpoint(t)
	inner, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(inner, opts)
	weighed, held, let = make(chan error, 16), make(chan *FramedCall, 16), make(chan struct{})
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
				err = k.Weigh(int64(k.Frame[0]) * mib)
				weighed <- err
				if err != nil {
					if err := k.Reply([]byte("ran")); err == nil {
						t.Error("a refused call could still reply")
					}
					return
				}
				held <- k
				<-let
				//unchecked: the client reports a reply it did not get
				k.Reply(digest(k.Frame))
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	return endpoint, weighed, held, let
}

// TestWeighRaisesTheCount weighs received requests against a 32 MiB share:
// the weight replaces the byte count, a small frame counts only above 16 MiB,
// and both refusals reach the client as certain answers.
func TestWeighRaisesTheCount(t *testing.T) {
	table := newRequestTable(32*mib, 64*mib)
	endpoint, weighed, held, let := weighedServer(t, SessionOptions{MaxRequest: 4 * mib, Requests: table})
	client := channelClient(t, endpoint)
	send := func(weight byte, n int) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := client.ExchangeFrameContext(t.Context(), largeFrame(weight, n))
			done <- err
		}()
		return done
	}
	refused := func(weight byte, n int, want error) {
		t.Helper()
		before := table.bytesHeld()
		err := <-send(weight, n)
		if !errors.Is(err, want) || !completeRefusal(err) {
			t.Fatalf("weight %d MiB in %d bytes: %v, want %v", weight, n, err, want)
		}
		if err := <-weighed; !errors.Is(err, want) {
			t.Fatalf("Weigh: %v", err)
		}
		waitHeld(t, table, before)
	}
	refused(33, 2*mib, ErrFrameTooLarge)
	refused(33, 64, ErrFrameTooLarge)
	var open []chan error
	for _, r := range []struct {
		weight byte
		n      int
		held   int64
	}{{16, 64, 0}, {17, 64, 17 * mib}, {3, 2 * mib, 20 * mib}, {1, 2 * mib, 22 * mib}} {
		open = append(open, send(r.weight, r.n))
		if err := <-weighed; err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		<-held
		if got := table.bytesHeld(); got != r.held {
			t.Fatalf("%+v: table holds %d", r, got)
		}
	}
	refused(17, 64, ErrRequestBusy)
	refused(11, 2*mib, ErrRequestBusy)
	close(let)
	for _, done := range open {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	waitHeld(t, table, 0)
}

// TestWeighRefusesASingleExchange gives the refusal to a caller that opened
// its own connection for one request.
func TestWeighRefusesASingleExchange(t *testing.T) {
	table := newRequestTable(32*mib, 64*mib)
	endpoint, weighed, _, _ := weighedServer(t, SessionOptions{MaxRequest: 4 * mib, Requests: table})
	c := rawDial(t, endpoint)
	rawWrite(t, c, words32(64), largeFrame(33, 64))
	rawExpect(t, c, words32(callRefused, reasonTooLarge))
	c.Close()
	if err := <-weighed; !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	if table.bytesHeld() != 0 {
		t.Fatal("a refused request is counted")
	}
}

// TestWeighKeepsTheWeight has KeepRequest carry the weight past Close, and
// refuses to weigh a closed call.
func TestWeighKeepsTheWeight(t *testing.T) {
	table := newRequestTable(32*mib, 64*mib)
	endpoint, weighed, held, let := weighedServer(t, SessionOptions{MaxRequest: 4 * mib, Requests: table})
	done := make(chan error, 1)
	go func() {
		_, err := channelClient(t, endpoint).ExchangeFrameContext(t.Context(), largeFrame(20, 2*mib))
		done <- err
	}()
	if err := <-weighed; err != nil {
		t.Fatal(err)
	}
	k := <-held
	release := k.KeepRequest()
	close(let)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := table.bytesHeld(); got != 20*mib {
		t.Fatalf("the kept request counts %d", got)
	}
	release()
	waitHeld(t, table, 0)
	k.Close()
	if err := k.Weigh(20 * mib); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a closed call: %v", err)
	}
}
