package remote

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/listen"
)

// v1RefusalObservation is how long the test watches for an unexpected frame
// after a certain refusal; the ready exchange completes in milliseconds, leaving
// about 99ms of the 100ms observation window as margin.
const v1RefusalObservation = 100 * time.Millisecond

// TestRemoteV2LargeRequestFollowsTheStatedSize sends a frame over 1 MiB on the
// oa-framed/2 transport to a server that states 64 MiB: it arrives whole, and
// a frame over the stated size is refused in the client with nothing sent.
func TestRemoteV2LargeRequestFollowsTheStatedSize(t *testing.T) {
	server, client := credentials(t)
	var calls atomic.Int32
	var received atomic.Int64
	address := startServer(t, Server{TLS: server, Admit: remoteTestPin(t, client), Timeout: 5 * time.Second,
		MaxFrame: 8 << 20, MaxRequestFrame: listen.MaxRequestFrame,
		Handler: func(_ context.Context, _ Peer, frame []byte) ([]byte, error) {
			calls.Add(1)
			received.Store(int64(len(frame)))
			return []byte("arrived"), nil
		}})
	c, err := Client(address, client, 5*time.Second, 0, remoteTestPin(t, server))
	if err != nil {
		t.Fatal(err)
	}
	frame := bytes.Repeat([]byte{7}, 4<<20)
	reply, err := c.ExchangeFrame(frame)
	if err != nil || string(reply) != "arrived" || received.Load() != int64(len(frame)) {
		t.Fatalf("4 MiB: reply %q, received %d, err %v", reply, received.Load(), err)
	}
	before := calls.Load()
	over := make([]byte, int(listen.MaxRequestFrame)+1)
	if _, err := c.ExchangeFrame(over); !errors.Is(err, listen.ErrFrameTooLarge) ||
		!errors.Is(err, listen.ErrRequestNotSent) || errors.Is(err, listen.ErrRequestUncertain) {
		t.Fatalf("over the stated size: %v", err)
	}
	if calls.Load() != before {
		t.Fatal("a refused request reached the handler")
	}
}

// TestRemoteV1ClientKeepsTheOneMiBRequestBound has a new client meet an
// oa-framed/1 server: the server states no size, so a frame over 1 MiB is
// refused in the client with nothing sent, and a small frame is served.
func TestRemoteV1ClientKeepsTheOneMiBRequestBound(t *testing.T) {
	serverTLS, clientTLS := credentials(t)
	handlerCalls := make(chan []byte, 4)
	address := startOldServer(t, serverTLS, clientTLS, func(frame []byte) []byte {
		handlerCalls <- append([]byte(nil), frame...)
		return frame
	})
	c, err := Client(address, clientTLS, 5*time.Second, 0, remoteTestPin(t, serverTLS))
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := c.ExchangeFrame([]byte("small")); err != nil || string(reply) != "small" {
		t.Fatalf("small call: %q %v", reply, err)
	}
	<-handlerCalls
	if _, err := c.ExchangeFrame(make([]byte, listen.DefaultMaxFrame+1)); !errors.Is(err, listen.ErrFrameTooLarge) ||
		!errors.Is(err, listen.ErrRequestNotSent) || errors.Is(err, listen.ErrRequestUncertain) {
		t.Fatalf("over 1 MiB to an oa-framed/1 server: %v", err)
	}
	select {
	case frame := <-handlerCalls:
		t.Fatalf("an oa-framed/1 server received a refused frame of %d bytes", len(frame))
	case <-time.After(v1RefusalObservation):
	}
}

// TestRemoteV1ClientStillServesANewServer has a raw oa-framed/1 client use a
// new server: it negotiates oa-framed/1, gets no capability word, and its
// frames are exchanged as before.
func TestRemoteV1ClientStillServesANewServer(t *testing.T) {
	serverTLS, clientTLS := credentials(t)
	address := startServer(t, Server{TLS: serverTLS, Admit: remoteTestPin(t, clientTLS), Timeout: 5 * time.Second,
		MaxFrame: 8 << 20, MaxRequestFrame: listen.MaxRequestFrame,
		Handler: func(_ context.Context, _ Peer, frame []byte) ([]byte, error) { return frame, nil }})
	raw, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	config := clientTLS.Clone()
	config.NextProtos = []string{Protocol}
	conn := tls.Client(raw, config)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != Protocol {
		t.Fatalf("negotiated %q, want %q", got, Protocol)
	}
	if err := listen.WriteFrameTo(conn, []byte("old client"), 0); err != nil {
		t.Fatal(err)
	}
	reply, err := listen.ReadFrameFrom(conn, 0)
	if err != nil || string(reply) != "old client" {
		t.Fatalf("reply %q, err %v", reply, err)
	}
}

// startOldServer serves one handler over raw oa-framed/1 TLS, as a server
// that predates oa-framed/2 and writes no capability word.
func startOldServer(t *testing.T, serverTLS, clientTLS *tls.Config, reply func([]byte) []byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := serverTLS.Clone()
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{Protocol}
	config.SessionTicketsDisabled = true
	verifyAdmission(config, remoteTestPin(t, clientTLS), false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn := tls.Server(raw, config)
				if conn.Handshake() != nil {
					return
				}
				frame, err := listen.ReadFrameFrom(conn, 8<<20)
				if err != nil {
					return
				}
				_ = listen.WriteFrameTo(conn, reply(frame), 8<<20)
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	return listener.Addr().String()
}
