package listen

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// One caller reads at most CallerShare requests at once: with that many of
// its requests half sent, a further whole request waits unread, and is served
// once one of the others is whole.
func TestOneCallerReadsAtMostItsShareOfRequests(t *testing.T) {
	share := CallerShare()
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	served := make(chan string, share+1)
	for range share + 1 {
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			k, err := ReceiveFramed(ctx, c, identity.Need{}, 1<<20)
			if err != nil {
				return
			}
			defer k.Close()
			served <- string(k.Frame)
			//unchecked: the test reads only what was dispatched
			k.Reply(nil)
		}()
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], 4)
	var first interface{ Write([]byte) (int, error) }
	for i := range share {
		conn, err := dialFramed(ctx, endpoint)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write(append(h[:], 'h', 'a')); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = conn
		}
	}
	// Each half-sent request has taken its reading slot once the next dial
	// is accepted; give the receivers the idle test window to reach it.
	time.Sleep(testIdle)
	whole, err := dialFramed(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer whole.Close()
	if _, err := whole.Write(append(h[:], 'w', 'h', 'o', 'l')); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-served:
		t.Fatalf("%q was served while the caller already read its share", got)
	case <-time.After(testIdle):
	}
	if _, err := first.Write([]byte("lf")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"half", "whol"} {
		select {
		case got := <-served:
			if got != "half" && got != "whol" {
				t.Fatalf("served %q", got)
			}
			_ = want
		case <-ctx.Done():
			t.Fatal("the waiting request was not served after a slot freed")
		}
	}
}
