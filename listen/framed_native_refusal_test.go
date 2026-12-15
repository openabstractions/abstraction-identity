package listen

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

type refusalReadWitness struct {
	bytes  atomic.Int64
	closed chan struct{}
	once   sync.Once
}

// Count reads below Sessions, where the receiver consumes native bytes.
type refusalWitnessConn struct {
	deadlineConn
	witness *refusalReadWitness
}

func (c *refusalWitnessConn) Read(p []byte) (int, error) {
	n, err := c.deadlineConn.Read(p)
	c.witness.bytes.Add(int64(n))
	return n, err
}

func (c *refusalWitnessConn) Close() error {
	err := c.deadlineConn.Close()
	c.witness.once.Do(func() { close(c.witness.closed) })
	return err
}

type refusalWitnessListener struct {
	Listener
	witness *refusalReadWitness
}

func (l *refusalWitnessListener) Accept() (Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	native, ok := conn.(deadlineConn)
	if !ok {
		conn.Close()
		return nil, errors.New("native stream has no deadline support")
	}
	return &refusalWitnessConn{deadlineConn: native, witness: l.witness}, nil
}

func TestFramedNativeEarlyRefusal(t *testing.T) {
	const limit = 16
	for _, route := range []struct {
		name      string
		sessions  bool
		opening   bool
		hello     bool
		reuse     bool
		readBytes int64
	}{
		{name: "single exchange", readBytes: 4},
		{name: "single exchange on session listener", sessions: true, readBytes: 4},
		{name: "session opening request", sessions: true, opening: true, readBytes: 4},
		{name: "session first request after hello", sessions: true, hello: true, readBytes: 8},
		{name: "reused session", sessions: true, reuse: true, readBytes: 9},
	} {
		for _, refusal := range []struct {
			name string
			need identity.Need
			body []byte
			want error
		}{
			{name: "size", need: framingNeed, body: bytes.Repeat([]byte{'.'}, limit+1), want: ErrFrameTooLarge},
			{name: "proof", need: identity.Need{User: identity.ProofSigned}, body: []byte("fixture"), want: identity.ErrNotProven},
		} {
			t.Run(route.name+"/"+refusal.name, func(t *testing.T) {
				endpoint := framedEndpoint(t)
				listener, err := ListenFramed(endpoint, framingNeed)
				if err != nil {
					t.Fatal(err)
				}
				witness := &refusalReadWitness{closed: make(chan struct{})}
				listener = &refusalWitnessListener{Listener: listener, witness: witness}
				if route.sessions {
					listener = Sessions(listener, SessionOptions{PlainFrames: true})
				}
				defer listener.Close()

				ctx, cancel := context.WithTimeout(context.Background(), DefaultFrameTimeout)
				defer cancel()
				bodyQueued := make(chan struct{})
				result := make(chan error, 1)
				go func() {
					if route.reuse {
						if err := nativeRefusalWarmup(ctx, listener, limit); err != nil {
							result <- err
							return
						}
					}
					conn, err := listener.Accept()
					if err != nil {
						result <- err
						return
					}
					select {
					case <-bodyQueued:
					case <-ctx.Done():
						conn.Close()
						result <- ctx.Err()
						return
					}
					call, err := ReceiveFramed(ctx, conn, refusal.need, limit)
					if call != nil {
						call.Close()
						result <- errors.New("refused request exposed a call")
						return
					}
					result <- err
				}()

				client, err := dialFramed(ctx, endpoint)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				deadline, _ := ctx.Deadline()
				if err := client.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}

				header := uint32(len(refusal.body))
				switch {
				case route.hello:
					nativeRefusalSessionAck(t, client, sessionHello, sessionAccept|helloAnswered)
					header |= sessionFlag
				case route.reuse:
					nativeRefusalSessionAck(t, client, sessionFlag|1, sessionAccept)
					if err := writeAll(client, []byte{'.'}); err != nil {
						t.Fatal(err)
					}
					var reply [5]byte
					if _, err := io.ReadFull(client, reply[:]); err != nil ||
						binary.BigEndian.Uint32(reply[:4]) != sessionFlag|1 || reply[4] != '.' {
						t.Fatalf("warmup session reply %x: %v", reply, err)
					}
					header |= sessionFlag
				case route.opening:
					nativeRefusalSessionAck(t, client, sessionFlag|header, sessionAccept)
					if err := writeAll(client, refusal.body); err != nil {
						t.Fatal(err)
					}
				}
				if !route.opening {
					if err := writeHeaded(client, header, refusal.body); err != nil {
						t.Fatal(err)
					}
				}
				close(bodyQueued)

				if refusal.want == identity.ErrNotProven {
					word, _, err := readUint32(client)
					if err != nil || word != proofRefusalHeader {
						t.Fatalf("proof refusal header %#x: %v", word, err)
					}
					var proof *ProofRefusal
					if err := readProofRefusal(client); !errors.As(err, &proof) ||
						proof.Attribute != "user" || proof.Required != identity.ProofSigned {
						t.Fatalf("proof refusal: %v", err)
					}
				}
				select {
				case err := <-result:
					if !errors.Is(err, refusal.want) {
						t.Fatalf("receive error = %v, want %v", err, refusal.want)
					}
				case <-ctx.Done():
					t.Fatal("receiver did not refuse with the body already queued")
				}
				select {
				case <-witness.closed:
				case <-ctx.Done():
					t.Fatal("receiver did not close the native stream")
				}
				if got := witness.bytes.Load(); got != route.readBytes {
					t.Fatalf("receiver read %d native bytes, want %d before the refused body", got, route.readBytes)
				}
				// A Unix peer can reset when it closes with unread data.
				if err := waitFrameEOF(client); err != nil && !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("peer did not observe a terminal refusal: %v", err)
				}
			})
		}
	}
}

func nativeRefusalWarmup(ctx context.Context, listener Listener, limit uint32) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	call, err := ReceiveFramed(ctx, conn, framingNeed, limit)
	if err != nil {
		return fmt.Errorf("warmup: %w", err)
	}
	defer call.Close()
	return call.Reply(call.Frame)
}

func nativeRefusalSessionAck(t *testing.T, client io.ReadWriter, head, want uint32) {
	t.Helper()
	if err := writeUint32(client, head); err != nil {
		t.Fatal(err)
	}
	if got, _, err := readUint32(client); err != nil || got != want {
		t.Fatalf("session acknowledgement %#x, want %#x: %v", got, want, err)
	}
}
