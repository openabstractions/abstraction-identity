package listen

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

func TestDedicatedParkedUsesVerifiedHelloAndChecksEncodedFrame(t *testing.T) {
	if err := identity.CanEver(Program); err != nil {
		t.Skip(err)
	}
	principal, err := identity.Self()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		caps uint32
		want string
	}{{"ordinary", 0, "ordinary"}, {"legacy", CapabilityTimeout, "timed"}, {"parked", CapabilityTimeout | capabilityParkedWait, "parked"}} {
		t.Run(test.name, func(t *testing.T) {
			// The fixture wraps its local listener to count connections. Opt
			// into parking explicitly, as the real local listener owner does.
			server := serveSessions(t, SessionOptions{
				Capabilities:    test.caps &^ capabilityParkedWait,
				PlainFrames:     test.caps == 0,
				localParkedWait: test.caps&capabilityParkedWait != 0,
			}, Program, echo)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			client := FrameClient{Endpoint: server.endpoint, Server: &ServerExpectation{
				Principal: principal, Program: identity.CanonicalProgramPath(program),
			}}
			session, err := client.OpenSession(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := session.Close(); err != nil {
					t.Error(err)
				}
			})
			if session.conn.capabilities != test.caps {
				t.Fatalf("dedicated hello caps %#x, want %#x", session.conn.capabilities, test.caps)
			}
			guardRefused := errors.New("test outgoing guard refused the encoded frame")
			GuardOutgoingFrames(func(raw []byte) error {
				if string(raw) == test.want {
					return guardRefused
				}
				return nil
			})
			t.Cleanup(func() { GuardOutgoingFrames(nil) })
			timed := func(int64) ([]byte, error) { return []byte("timed"), nil }
			parked := func(ms *int64) ([]byte, error) {
				if ms == nil || *ms <= 0 {
					t.Fatalf("negotiated wire budget %v", ms)
				}
				return []byte("parked"), nil
			}
			if reply, expired, err := session.ExchangeFrameParkedContext(ctx, []byte("ordinary"), timed, parked); len(reply) != 0 || expired || !errors.Is(err, guardRefused) {
				t.Fatalf("guard outcome %q, %t, %v", reply, expired, err)
			}
			GuardOutgoingFrames(nil)
			reply, expired, err := session.ExchangeFrameParkedContext(ctx, []byte("ordinary"), timed, parked)
			if string(reply) != test.want || expired || err != nil {
				t.Fatalf("dedicated exchange %q, %t, %v; want %q", reply, expired, err, test.want)
			}
		})
	}
}

func parkedDedicatedFixture(t *testing.T, timeout time.Duration) (*FrameSession, net.Conn) {
	t.Helper()
	client, peer := net.Pipe()
	session := &FrameSession{
		conn:    &serverConn{Conn: client, ctx: t.Context(), capabilities: CapabilityTimeout | capabilityParkedWait},
		timeout: timeout, limit: DefaultMaxFrame, request: DefaultMaxFrame, stop: func() bool { return true },
		calls: make(chan struct{}, 1),
	}
	t.Cleanup(func() {
		if err := errors.Join(session.Close(), peer.Close()); err != nil {
			t.Error(err)
		}
	})
	return session, peer
}

type parkedCompletionConn struct {
	net.Conn
	cutoff <-chan struct{}
}

func (c parkedCompletionConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == nil {
		<-c.cutoff // Preserve the full report and hold its observation until cutoff.
	}
	return n, err
}

func TestDedicatedParkedAdmissionAndWriteCutoff(t *testing.T) {
	encode := func(*int64) ([]byte, error) { return []byte("parked"), nil }
	t.Run("write completes at cutoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session, peer := parkedDedicatedFixture(t, 0)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			session.conn.Conn = parkedCompletionConn{Conn: session.conn.Conn, cutoff: ctx.Done()}
			observed := make(chan error, 1)
			go func() { observed <- takeParkedDedicatedFrame(peer) }()
			reply, expired, err := session.ExchangeFrameParkedContext(ctx, []byte("ordinary"), nil, encode)
			if readErr := <-observed; readErr != nil {
				t.Fatalf("fixture did not receive a full request: %v", readErr)
			}
			if len(reply) != 0 || expired || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("late write became a completed parked wait: %q, %t, %v", reply, expired, err)
			}
			var tail [1]byte
			if _, err := peer.Read(tail[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("late write left the session open: %v", err)
			}
		})
	})
	t.Run("waiting callers leave active call alone", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session, peer := parkedDedicatedFixture(t, time.Millisecond)
			active := make(chan error, 1)
			go func() {
				reply, expired, err := session.ExchangeFrameParkedContext(t.Context(), []byte("ordinary"), nil, encode)
				if string(reply) != "done" || expired || err != nil {
					active <- fmt.Errorf("active exchange %q, %t, %v", reply, expired, err)
					return
				}
				active <- nil
			}()
			if err := takeParkedDedicatedFrame(peer); err != nil {
				t.Fatal(err)
			}

			budget := time.Second
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			start := time.Now()
			contenders := make(chan error, 2)
			go func() {
				_, err := session.ExchangeFrameContext(ctx, []byte("waiting ordinary"))
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != budget {
					contenders <- fmt.Errorf("ordinary admission %v at %v", err, time.Since(start))
					return
				}
				contenders <- nil
			}()
			go func() {
				_, expired, err := session.ExchangeFrameParkedContext(ctx, []byte("waiting parked"), nil, func(*int64) ([]byte, error) {
					return nil, errors.New("queued call reached encoding")
				})
				if expired || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != budget {
					contenders <- fmt.Errorf("parked admission %t, %v at %v", expired, err, time.Since(start))
					return
				}
				contenders <- nil
			}()
			<-ctx.Done()
			synctest.Wait()
			for range 2 {
				select {
				case err := <-contenders:
					if err != nil {
						t.Error(err)
					}
				default:
					t.Error("an expired contender still depends on the active call")
				}
			}
			if err := writeHeaded(peer, sessionFlag|4, []byte("done")); err != nil {
				t.Fatal(err)
			}
			if err := <-active; err != nil {
				t.Fatal(err)
			}
		})
	})
}

func takeParkedDedicatedFrame(peer net.Conn) error {
	h, _, err := readUint32(peer)
	if err != nil || h&sessionFlag == 0 {
		return fmt.Errorf("parked frame header %#x: %v", h, err)
	}
	frame, err := readFrameBody(peer, h&lengthMask, DefaultMaxFrame)
	if err != nil || string(frame) != "parked" {
		return fmt.Errorf("parked frame %q: %v", frame, err)
	}
	return nil
}

func TestDedicatedParkedIgnoresConfiguredTimeoutWithoutCallerBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		configured := time.Second
		serverDelay := 2 * configured
		session, peer := parkedDedicatedFixture(t, configured)
		start := time.Now()
		served := make(chan struct{})
		go func() {
			defer close(served)
			if err := takeParkedDedicatedFrame(peer); err != nil {
				t.Error(errors.Join(err, peer.Close()))
				return
			}
			time.Sleep(serverDelay)
			if err := writeHeaded(peer, sessionFlag|4, []byte("done")); err != nil {
				t.Error(err)
			}
		}()
		reply, expired, err := session.ExchangeFrameParkedContext(t.Context(), []byte("ordinary"), nil, func(ms *int64) ([]byte, error) {
			if ms != nil {
				t.Fatal("park invented a wire budget from the configured timeout")
			}
			return []byte("parked"), nil
		})
		if string(reply) != "done" || expired || err != nil || time.Since(start) != serverDelay {
			t.Fatalf("undated exchange %q, %t, %v after %v", reply, expired, err, time.Since(start))
		}
		<-served
	})
}

func TestDedicatedParkedCallerDeadlineClosesOnlyTheSentCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := time.Second + time.Microsecond
		session, peer := parkedDedicatedFixture(t, 0)
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		start := time.Now()
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			if err := takeParkedDedicatedFrame(peer); err != nil {
				t.Error(errors.Join(err, peer.Close()))
				return
			}
			var tail [1]byte
			if _, err := peer.Read(tail[:]); !errors.Is(err, io.EOF) {
				t.Errorf("expired call left its dedicated session open: %v", err)
			}
			if err := writeHeaded(peer, sessionFlag|4, []byte("late")); err == nil {
				t.Error("the closed session accepted a late reply")
			}
		}()
		encode := func(ms *int64) ([]byte, error) {
			if ms == nil || *ms != 1001 {
				t.Fatalf("parked wire budget %v, want rounded-up 1001", ms)
			}
			return []byte("parked"), nil
		}
		reply, expired, err := session.ExchangeFrameParkedContext(ctx, []byte("ordinary"), nil, encode)
		if len(reply) != 0 || !expired || err != nil || time.Since(start) != budget {
			t.Fatalf("caller cutoff %q, %t, %v at %v", reply, expired, err, time.Since(start))
		}
		<-peerDone
		if _, expired, err := session.ExchangeFrameParkedContext(ctx, []byte("ordinary"), nil, encode); expired || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("an unsent call was counted as a parked expiry: %t, %v", expired, err)
		}
	})
}

func TestDedicatedParkedPreservesEarlierEOFAfterCutoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := time.Second
		session, peer := parkedDedicatedFixture(t, 0)
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		stop, err := session.conn.use(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		reader := &parkedSessionReader{conn: session.conn}
		if err := peer.Close(); err != nil {
			t.Fatal(err)
		}
		_, _, readErr := session.readReply(reader)
		if !errors.Is(readErr, io.EOF) || reader.failedRead.IsZero() {
			t.Fatalf("fixture did not observe a genuine native read error: %v", readErr)
		}
		// Hold classification past cutoff after the receive obtained the error.
		<-ctx.Done()
		if end := reader.callerEnd(ctx, readErr); end != nil {
			t.Fatalf("observed EOF was converted into a local expiry: %v", end)
		}
		if end := reader.callerEnd(ctx, nil); !errors.Is(end, context.DeadlineExceeded) {
			t.Fatalf("a success processed after cutoff would escape: %v", end)
		}
	})
}
