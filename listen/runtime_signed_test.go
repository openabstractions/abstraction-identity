package listen

import (
	"errors"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// runtimeExchange makes one exchange with a server in this process, whose
// image is this test binary, under an installed lookup's expectation.
func runtimeExchange(t *testing.T, runtimeSigned bool) error {
	t.Helper()
	runtimeVerdicts.Range(func(k, _ any) bool { runtimeVerdicts.Delete(k); return true })
	return runtimeExchangeAgain(t, runtimeSigned)
}

// runtimeExchangeAgain is runtimeExchange with the verdicts already held.
func runtimeExchangeAgain(t *testing.T, runtimeSigned bool) error {
	t.Helper()
	if runtimePublisher.Load() == nil {
		SetRuntimePublisher(func(identity.ImageEvidence) bool { return false })
	}
	endpoint := framedEndpoint(t)
	listener, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b, err := readFrame(conn, 1024)
		if err == nil {
			_ = writeFrame(conn, b, 1024)
		}
		var end [1]byte
		conn.Read(end[:])
	}()
	if pending, ok := listener.(interface{ waitForPendingAccept(*testing.T) }); ok {
		pending.waitForPendingAccept(t)
	}
	expectation := currentServerExpectation(t)
	expectation.RuntimeSigned = runtimeSigned
	timeout := time.Minute
	if deadline, ok := t.Deadline(); ok {
		timeout = time.Until(deadline) / 2
	}
	client := FrameClient{Endpoint: endpoint, Server: &expectation, Timeout: timeout, noChannel: true}
	_, err = client.ExchangeFrame([]byte("payload"))
	return err
}

// A check that could not read the runtime image refuses that connection
// only; the next connection to the same server reads the image again.
func TestRuntimeReadErrorIsAskedAgain(t *testing.T) {
	runtimeVerdicts.Range(func(k, _ any) bool { runtimeVerdicts.Delete(k); return true })
	SetRuntimePublisher(func(identity.ImageEvidence) bool { return true })
	t.Cleanup(func() { SetRuntimePublisher(nil) })
	saved := readRuntimeImage
	t.Cleanup(func() { readRuntimeImage = saved })
	reads := 0
	readRuntimeImage = func(string, runtimePeer) (identity.Code, identity.Proof, identity.RuntimeImageRule, error) {
		reads++
		if reads == 1 {
			return identity.Code{}, identity.ProofNone, identity.RuntimeImageRule{}, errors.New("the file is in use")
		}
		return identity.Code{Trusted: true}, identity.ProofBound, identity.RuntimeImageRule{}, nil
	}
	process := identity.Process{PID: 4242, StartTime: time.Unix(1, 0)}
	if err := checkRuntimeImage(process, "runtime", runtimePeer{}); err == nil {
		t.Fatal("an unreadable runtime image connected")
	}
	if err := checkRuntimeImage(process, "runtime", runtimePeer{}); err != nil {
		t.Fatalf("a read error was kept as the server's verdict: %v", err)
	}
	if err := checkRuntimeImage(process, "runtime", runtimePeer{}); err != nil || reads != 2 {
		t.Fatalf("a real verdict was not kept: %v after %d reads", err, reads)
	}
}
