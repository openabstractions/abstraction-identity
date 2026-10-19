package listen

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

func TestOwnedFrameSessionClassifiesLegacyHelloClose(t *testing.T) {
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
	expect := ServerExpectation{Principal: principal, Program: identity.CanonicalProgramPath(program)}
	for _, test := range []struct {
		name  string
		reply []byte
	}{
		{name: "legacy closes without replying"},
		{name: "partial reply stays a failure", reply: []byte{0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint := framedEndpoint(t)
			listener, err := ListenFramed(endpoint, Program)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			answered := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					answered <- err
					return
				}
				hello, _, err := readUint32(conn)
				if err == nil && hello != sessionHello {
					err = ErrSessionProtocol
				}
				if err == nil && len(test.reply) != 0 {
					_, err = conn.Write(test.reply)
				}
				answered <- errors.Join(err, conn.Close())
			}()
			ctx, cancel := context.WithTimeout(t.Context(), DefaultFrameTimeout)
			defer cancel()
			session, err := (FrameClient{Endpoint: endpoint, Server: &expect}).OpenSession(ctx)
			if session != nil {
				session.Close()
			}
			if err == nil || errors.Is(err, ErrNoSession) != (len(test.reply) == 0) {
				t.Fatalf("OpenSession = %v", err)
			}
			select {
			case err := <-answered:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestOwnedFrameSessionOutlivesRepliesAndEndsOnDisconnect(t *testing.T) {
	if err := identity.CanEver(Program); err != nil {
		t.Skip(err)
	}
	type lifetime struct {
		request, session <-chan struct{}
	}
	calls := make(chan lifetime, 2)
	server := serveSessions(t, SessionOptions{}, Program, func(call *FramedCall) error {
		calls <- lifetime{call.WaitContext().Done(), call.SessionDone()}
		return echo(call)
	})
	principal, err := identity.Self()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	session, err := (FrameClient{Endpoint: server.endpoint, Server: &ServerExpectation{
		Principal: principal, Program: identity.CanonicalProgramPath(program),
	}}).OpenSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	var physical <-chan struct{}
	for _, value := range []string{"first", "second"} {
		frame, err := session.ExchangeFrameContext(ctx, []byte(value))
		if err != nil || string(frame) != value {
			t.Fatalf("exchange %q: %q, %v", value, frame, err)
		}
		got := <-calls
		select {
		case <-got.request:
		case <-ctx.Done():
			t.Fatal("the completed call retained its request context")
		}
		if got.session == nil || physical != nil && physical != got.session {
			t.Fatal("the exchanges did not share the verified physical session")
		}
		physical = got.session
		select {
		case <-physical:
			t.Fatal("a completed request ended the physical session")
		default:
		}
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-physical:
	case <-ctx.Done():
		t.Fatal("the physical session did not end after disconnect")
	}
}
