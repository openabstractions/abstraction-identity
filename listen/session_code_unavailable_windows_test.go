//go:build oa_identitytest && windows

package listen

import (
	"os"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// sessionPeerCodeUnavailable serves sessions whose handler reports, per call,
// whether the bound peer's code check could not be performed.
func sessionPeerCodeUnavailable(t *testing.T) (*sessionServer, chan bool) {
	t.Helper()
	unchecked := make(chan bool, 64)
	s := serveSessions(t, SessionOptions{}, framingNeed, func(k *FramedCall) error {
		peer, err := k.Peer()
		if err != nil {
			t.Errorf("call without a peer: %v", err)
			return err
		}
		unchecked <- peer.CodeUnavailable()
		return k.Reply(k.Frame)
	})
	return s, unchecked
}

func sessionExchanges(t *testing.T, s *sessionServer, unchecked chan bool, n int) []bool {
	t.Helper()
	client := FrameClient{Endpoint: s.endpoint, Timeout: 2 * time.Second, Sessions: true, noChannel: true}
	seen := make([]bool, 0, n)
	for i := 0; i < n; i++ {
		if reply, err := client.ExchangeFrame([]byte("call")); err != nil || string(reply) != "call" {
			t.Fatalf("exchange %d: %q, %v", i, reply, err)
		}
		<-s.frames
		seen = append(seen, <-unchecked)
	}
	return seen
}

// A session whose peer's code check could not be performed serves its first
// call and retires; the client's next call binds on a new session, whose
// check reads again and passes, and that session carries the later calls.
func TestASessionWhoseCodeCheckFailedServesOneCallThenBindsAgain(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, unchecked := sessionPeerCodeUnavailable(t)
	identity.IdentityTestFailCodeCheck(t, exe, 1)
	seen := sessionExchanges(t, s, unchecked, 4)
	if want := []bool{true, false, false, false}; !equalBools(seen, want) {
		t.Fatalf("code unavailable per call %v, want %v", seen, want)
	}
	if got := s.physical.accepted.Load(); got != 2 {
		t.Fatalf("%d physical connections, want 2: the unchecked one and its successor", got)
	}
}

// A peer whose check finished keeps one session for every call.
func TestASessionWhoseCodeCheckFinishedKeepsItsConnection(t *testing.T) {
	s, unchecked := sessionPeerCodeUnavailable(t)
	seen := sessionExchanges(t, s, unchecked, 4)
	if want := []bool{false, false, false, false}; !equalBools(seen, want) {
		t.Fatalf("code unavailable per call %v, want %v", seen, want)
	}
	if got := s.physical.accepted.Load(); got != 1 {
		t.Fatalf("%d physical connections, want 1", got)
	}
}

// While the check keeps failing, every call is served on its own session with
// one code check each, and nothing reads in a loop.
func TestASessionWhoseCodeCheckKeepsFailingServesEachCallOnce(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, unchecked := sessionPeerCodeUnavailable(t)
	const failures, calls = 1000, 4
	identity.IdentityTestFailCodeCheck(t, exe, failures)
	seen := sessionExchanges(t, s, unchecked, calls)
	if want := []bool{true, true, true, true}; !equalBools(seen, want) {
		t.Fatalf("code unavailable per call %v, want %v", seen, want)
	}
	if got := s.physical.accepted.Load(); got != calls {
		t.Fatalf("%d physical connections for %d calls", got, calls)
	}
	if checks := failures - identity.IdentityTestCodeCheckFailuresLeft(exe); checks != calls {
		t.Fatalf("%d code checks for %d calls", checks, calls)
	}
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// An open channel whose peer's code check could not be performed retires
// after its first call; the next call opens a new channel whose check reads
// again and passes, and that channel carries the later calls.
func TestAChannelWhoseCodeCheckFailedServesOneCallThenBindsAgain(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, unchecked := sessionPeerCodeUnavailable(t)
	identity.IdentityTestFailCodeCheck(t, exe, 1)
	client := FrameClient{Endpoint: s.endpoint, Timeout: 2 * time.Second, Sessions: true}
	var seen []bool
	for i := 0; i < 4; i++ {
		if reply, err := client.ExchangeFrame([]byte("call")); err != nil || string(reply) != "call" {
			t.Fatalf("exchange %d: %q, %v", i, reply, err)
		}
		<-s.frames
		seen = append(seen, <-unchecked)
	}
	if want := []bool{true, false, false, false}; !equalBools(seen, want) {
		t.Fatalf("code unavailable per call %v, want %v", seen, want)
	}
	if got := s.physical.accepted.Load(); got != 2 {
		t.Fatalf("%d physical connections, want 2: the unchecked channel and its successor", got)
	}
}
