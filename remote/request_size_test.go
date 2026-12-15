package remote

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/listen"
)

// v1RefusalObservation is how long the test watches for an unexpected frame
// after a certain refusal; the ready exchange completes in milliseconds, leaving
// about 99ms of the 100ms observation window as margin.
const v1RefusalObservation = 100 * time.Millisecond

// TestRemoteV1ClientKeepsTheOneMiBRequestBound has a new client meet an
// server: a frame over 1 MiB is refused in the client with nothing sent, and a
// small frame is served.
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
// new server: it negotiates oa-framed/1 and its frames are exchanged as
// before.
func TestRemoteV1ClientStillServesANewServer(t *testing.T) {
	serverTLS, clientTLS := credentials(t)
	address := startServer(t, Server{TLS: serverTLS, Admit: remoteTestPin(t, clientTLS), Timeout: 5 * time.Second,
		MaxFrame: 8 << 20, MaxRequestFrame: listen.DefaultMaxFrame,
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

// startOldServer serves one handler over raw oa-framed/1 TLS.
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
