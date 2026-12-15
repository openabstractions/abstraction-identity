package listen

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

type parkedTestPipe struct {
	net.Conn
	beforeDeadline func(time.Time)
	attempted      chan struct{}
	written        atomic.Int64
}

func (p *parkedTestPipe) Bind() (*identity.Binding, error) { return nil, identity.ErrNoBinding }

func (p *parkedTestPipe) SetDeadline(end time.Time) error {
	if p.beforeDeadline != nil {
		p.beforeDeadline(end)
	}
	return p.Conn.SetDeadline(end)
}

func (p *parkedTestPipe) Write(b []byte) (int, error) {
	select {
	case p.attempted <- struct{}{}:
	default:
	}
	n, err := p.Conn.Write(b)
	p.written.Add(int64(n))
	return n, err
}

// The fake session starts after an authenticated body has been consumed.
// The byte stream is net.Pipe, so deadlines unblock real Go Read and Write.
// Session completion still belongs to the handler's Close, as in session.run.
func parkedFixture(t *testing.T, framing context.Context) (*FramedCall, *parkedTestPipe, net.Conn, chan struct{}) {
	t.Helper()
	server, client := net.Pipe()
	pipe := &parkedTestPipe{Conn: server, attempted: make(chan struct{}, 1)}
	listener := &sessionListener{done: make(chan struct{})}
	s := &session{l: listener, pc: pipe, done: make(chan struct{})}
	c := &sessionCall{s: s, headerAt: 4, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(framing)
	k := &FramedCall{conn: c, ctx: ctx, cancel: cancel, limit: 64}
	k.stop = context.AfterFunc(ctx, func() { k.abort(nil) })
	go func() {
		<-c.done
		server.Close()
		close(s.done)
	}()
	t.Cleanup(func() {
		k.Close()
		client.Close()
		<-s.done
	})
	return k, pipe, client, listener.done
}

func finishParkedFixtureReply(k *FramedCall) error {
	// An actual Reply rechecks native proof between the read join and send.
	if err := k.finishWatching(); err != nil {
		return err
	}
	return k.writeParkedReply([]byte("answer"))
}

func TestFramedParkedFramingAbortWinner(t *testing.T) {
	t.Run("absolute framing deadline before callback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The framing callback is deliberately pending at its exact cutoff.
			framing := pendingDeadlineContext{Context: t.Context(), deadline: time.Now()}
			k, _, _, _ := parkedFixture(t, framing)
			if err := k.promoteParked(t.Context(), time.Time{}); !errors.Is(err, context.DeadlineExceeded) || k.park != nil {
				t.Fatalf("expired frame promoted: %v", err)
			}
		})
	})
	t.Run("framing callback wins before promotion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			k, _, _, _ := parkedFixture(t, t.Context())
			k.abort(nil)
			if err := k.promoteParked(t.Context(), time.Time{}); !errors.Is(err, net.ErrClosed) || k.park != nil {
				t.Fatalf("aborted frame promoted: %v", err)
			}
		})
	})
	t.Run("promotion wins over the obsolete callback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// One virtual second is the read cutoff, not a parked-call limit.
			const frameWindow = time.Second
			framing, cancel := context.WithTimeout(t.Context(), frameWindow)
			defer cancel()
			k, _, client, _ := parkedFixture(t, framing)
			if err := k.promoteParked(t.Context(), time.Time{}); err != nil {
				t.Fatal(err)
			}
			wait := k.WaitContext()
			time.Sleep(frameWindow)
			k.abort(nil) // The old callback reached the call after promotion.
			synctest.Wait()
			if wait.Err() != nil {
				t.Fatalf("obsolete framing callback ended park: %v", wait.Err())
			}
			answer := make(chan string, 1)
			go func() {
				header, _, err := readUint32(client)
				if err != nil || header&sessionFlag == 0 {
					t.Errorf("reply header %#x: %v", header, err)
					answer <- ""
					return
				}
				frame, err := readFrameBody(client, header&lengthMask, 64)
				if err != nil {
					t.Error(err)
				}
				answer <- string(frame)
			}()
			if err := finishParkedFixtureReply(k); err != nil || <-answer != "answer" {
				t.Fatalf("promoted call did not reply on its session: %v", err)
			}
		})
	})
}

func TestFramedParkedPeerEndPreventsReply(t *testing.T) {
	for _, trailing := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			k, wire, client, _ := parkedFixture(t, t.Context())
			if err := k.promoteParked(t.Context(), time.Time{}); err != nil {
				t.Fatal(err)
			}
			wait := k.WaitContext()
			if trailing {
				// A lone control prefix must end the wait without another read.
				if _, err := client.Write([]byte{0xff}); err != nil {
					t.Fatal(err)
				}
			} else {
				client.Close()
			}
			synctest.Wait()
			if wait.Err() == nil {
				t.Fatal("parked peer termination did not wake the wait")
			}
			if err := finishParkedFixtureReply(k); err == nil || len(wire.attempted) != 0 {
				t.Fatalf("peer end admitted reply: %v, writes %d", err, len(wire.attempted))
			}
		})
	}
}

func TestFramedParkedShutdownStopsOnlyParked(t *testing.T) {
	for _, parked := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			k, wire, _, shutdown := parkedFixture(t, t.Context())
			if parked {
				if err := k.promoteParked(t.Context(), time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			wait := k.WaitContext()
			close(shutdown)
			synctest.Wait()
			if (wait.Err() != nil) != parked {
				t.Fatalf("shutdown with park=%v gave %v", parked, wait.Err())
			}
			if parked {
				if err := finishParkedFixtureReply(k); err == nil || len(wire.attempted) != 0 {
					t.Fatalf("shutdown admitted reply: %v, writes %d", err, len(wire.attempted))
				}
			}
		})
	}
}

func TestFramedParkedReplyRechecksHeldCutoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k, wire, _, _ := parkedFixture(t, t.Context())
		// Hold deadline installation until the virtual hard cutoff has passed.
		const wireBudget = 3 * time.Second
		end := time.Now().Add(wireBudget)
		if err := k.promoteParked(t.Context(), end); err != nil {
			t.Fatal(err)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		var held sync.Once
		wire.beforeDeadline = func(deadline time.Time) {
			if deadline.Equal(end) {
				held.Do(func() {
					close(entered)
					<-release
				})
			}
		}
		done := make(chan error, 1)
		go func() { done <- finishParkedFixtureReply(k) }()
		<-entered
		time.Sleep(wireBudget)
		close(release)
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) || len(wire.attempted) != 0 {
			t.Fatalf("hard cutoff admitted reply: %v, writes %d", err, len(wire.attempted))
		}
	})
}

func TestFramedParkedEndInterruptsStalledWrite(t *testing.T) {
	for _, closeCall := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			k, wire, _, shutdown := parkedFixture(t, t.Context())
			if err := k.promoteParked(t.Context(), time.Time{}); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- finishParkedFixtureReply(k) }()
			<-wire.attempted
			// net.Pipe has no buffer and the peer never reads this response.
			synctest.Wait()
			if closeCall {
				go k.Close()
			} else {
				close(shutdown)
			}
			synctest.Wait()
			select {
			case err := <-done:
				if err == nil || wire.written.Load() != 0 {
					t.Fatalf("stalled reply ended with %v after sending %d bytes", err, wire.written.Load())
				}
			default:
				// Let the test fixture release the writer even on a regression.
				wire.Conn.Close()
				t.Fatalf("parked ending did not interrupt the stalled writer (direct close=%v)", closeCall)
			}
		})
	}
}

// A parked call ends with its park: the handler of a long park that answers
// in time is not reported as returning after its call ended, and one that
// returns long after the park ended is.
func TestFramedParkedOverrunCountsFromThePark(t *testing.T) {
	for _, late := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var logged bytes.Buffer
			log.SetOutput(&logged)
			defer log.SetOutput(os.Stderr)
			k, _, client, _ := parkedFixture(t, t.Context())
			k.Frame = []byte(`{"version":1,"service":"abstraction.test/park@1","method":"Observe"}`)
			k.watchOverrun()
			parked, endPark := context.WithCancel(t.Context())
			defer endPark()
			if err := k.promoteParked(parked, time.Time{}); err != nil {
				t.Fatal(err)
			}
			go io.Copy(io.Discard, client)
			// The park outlasts the read window many times over: ten
			// windows of the bubble's fake clock, no real time.
			parkSpan := 10 * IOIdle()
			time.Sleep(parkSpan)
			if late {
				endPark()
				synctest.Wait()
				time.Sleep(parkSpan)
			}
			k.Close()
			if reported := strings.Contains(logged.String(), "abstraction.test/park@1.Observe"); reported != late {
				t.Fatalf("late=%v: log %q", late, logged.String())
			}
		})
	}
}
