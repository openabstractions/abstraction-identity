package listen

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// Channels through the real listener, session listener, ReceiveFramed need
// check and Reply (FRAMING.md "Channels"): one sanity test per feature, here
// bind once then reuse, and the caller's identity on reuse;
// ipc_targets_windows_test.go runs the benchmark.

// channelClient is a default client: every call goes on the endpoint's
// channel. The channel registry is per process, so each test ends its own.
// channelTestCall bounds one test call. Calls here take under a millisecond
// and sixteen at once a few; the limit is a thousand times that for
// parallel load.
const channelTestCall = 5 * time.Second

func channelClient(t *testing.T, endpoint string) FrameClient {
	t.Helper()
	t.Cleanup(closeChannels)
	return FrameClient{Endpoint: endpoint, Timeout: channelTestCall}
}

func TestChannelCarriesConcurrentCallsOnOneBinding(t *testing.T) {
	const callers = 16
	var arrived atomic.Int32
	together := make(chan struct{})
	s := serveSessions(t, SessionOptions{}, framingNeed, func(k *FramedCall) error {
		// Every call waits until all of them are in their handlers at once.
		if arrived.Add(1) == callers {
			close(together)
		}
		select {
		case <-together:
		case <-k.WaitContext().Done():
			return errors.New("calls did not run concurrently")
		}
		return k.Reply(k.Frame)
	})
	client := channelClient(t, s.endpoint)
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			want := fmt.Appendf(nil, "call %d", i)
			reply, err := client.ExchangeFrame(want)
			if err == nil && !bytes.Equal(reply, want) {
				err = fmt.Errorf("call %d got %q", i, reply)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := s.physical.accepted.Load(); got != 1 {
		t.Fatalf("%d connections carried %d concurrent calls, want 1", got, callers)
	}
}

// Every call on a reused channel carries the caller bound when it opened.
func TestChannelKeepsTheCallersIdentity(t *testing.T) {
	callers := make(chan string, 3)
	s := serveSessions(t, SessionOptions{}, framingNeed, func(k *FramedCall) error {
		callers <- fmt.Sprint(k.Caller)
		return k.Reply(k.Frame)
	})
	client := channelClient(t, s.endpoint)
	for i := range 3 {
		if _, err := client.ExchangeFrame([]byte("who")); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	first := <-callers
	for range 2 {
		if pid := <-s.pids; pid != os.Getpid() {
			t.Fatalf("a call was bound to pid %d, want this process %d", pid, os.Getpid())
		}
		if got := <-callers; got != first {
			t.Fatalf("a reused channel's call saw caller %s, the first saw %s", got, first)
		}
	}
	if got := s.physical.accepted.Load(); got != 1 {
		t.Fatalf("%d connections, want the one channel", got)
	}
}

// Admitting a connection beyond the session bound evicts idle sessions only:
// a channel with a call in flight keeps serving later calls on its binding.
func TestAdmissionKeepsABusyChannel(t *testing.T) {
	release := make(chan struct{})
	s := serveSessions(t, SessionOptions{MaxSessions: 1}, framingNeed, func(k *FramedCall) error {
		if string(k.Frame) == "hold" {
			<-release
		}
		return k.Reply(k.Frame)
	})
	client := channelClient(t, s.endpoint)
	held := make(chan error, 1)
	go func() {
		_, err := client.ExchangeFrame([]byte("hold"))
		held <- err
	}()
	<-s.frames // the channel is busy with the held call
	other := FrameClient{Endpoint: s.endpoint, Timeout: channelTestCall, Sessions: true, noChannel: true}
	if _, err := other.ExchangeFrame([]byte("other")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExchangeFrame([]byte("later")); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if got := s.physical.accepted.Load(); got != 2 {
		t.Fatalf("%d connections, want the busy channel and the other caller's one", got)
	}
}

// A channel whose bound process has exited retires: later calls go to a new
// channel with a new binding.
func TestChannelRetiresWhenItsProcessIsGone(t *testing.T) {
	s := serveSessions(t, SessionOptions{}, framingNeed, func(k *FramedCall) error {
		if string(k.Frame) == "exit" {
			c := k.conn.(*channelCall).c
			c.mu.Lock()
			c.peerAlive = func(*identity.Binding) (bool, error) { return false, nil }
			c.mu.Unlock()
		}
		return k.Reply(k.Frame)
	})
	client := channelClient(t, s.endpoint)
	if _, err := client.ExchangeFrame([]byte("exit")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExchangeFrame([]byte("gone")); err == nil {
		t.Fatal("a call on the channel of an exited process was served")
	}
	if reply, err := client.ExchangeFrame([]byte("new")); err != nil || string(reply) != "new" {
		t.Fatalf("a call after retirement: %q %v", reply, err)
	}
	if got := s.physical.accepted.Load(); got != 2 {
		t.Fatalf("%d connections, want the retired channel and a new one", got)
	}
}
