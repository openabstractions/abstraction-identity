package listen

import (
	"context"
	"math"
	"testing"
	"time"
)

// An observation with no configured limit outlives its own wait: the wait
// extends only a limit the caller set (IPC-D1), so an undated call stays
// undated and receives a reply sent after the wait has passed.
func TestFrameClientWithWaitKeepsUndatedCallUndated(t *testing.T) {
	const wait = 20 * time.Millisecond
	// hold is when the receiver replies. Any delay past wait shows the
	// failure, which ended such a call at wait; 5x leaves room for scheduling.
	const hold = 5 * wait
	if got := (FrameClient{Timeout: time.Second}).WithWait(wait).Timeout; got != time.Second+wait {
		t.Fatalf("configured limit not extended: %v", got)
	}
	if got := (FrameClient{Timeout: -1}).WithWait(wait).Timeout; got != -1 {
		t.Fatalf("expired limit changed: %v", got)
	}
	if got := (FrameClient{Timeout: math.MaxInt64 - 1}).WithWait(wait).Timeout; got != math.MaxInt64 {
		t.Fatalf("limit did not saturate: %v", got)
	}
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client := (FrameClient{Endpoint: endpoint}).WithWait(wait)
	if client.Timeout != 0 {
		t.Fatalf("undated client gained a limit: %v", client.Timeout)
	}
	done := make(chan error, 1)
	go func() {
		body, err := client.ExchangeFrame([]byte("observe"))
		if err == nil && string(body) != "unchanged" {
			t.Errorf("reply %q", body)
		}
		done <- err
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ReceiveFramed(context.Background(), c, framingNeed, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	// The receiver holds the reply past the wait, as an unchanged observe
	// answers at the end of its wait plus its own processing.
	<-time.After(hold)
	if err := k.Reply([]byte("unchanged")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal("undated observation expired before its reply:", err)
	}
}
