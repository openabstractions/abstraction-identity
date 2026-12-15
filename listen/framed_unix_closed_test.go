//go:build !windows

package listen

import (
	"net"
	"os"
	"syscall"
	"testing"
)

// TestAWriteToAClosedUnixPeerReadsTheQueuedRefusal: macOS reports the closed
// peer of TestFreshSessionCallerProofRefusalIsTerminal as ENOTCONN, as the
// hosted macOS runner showed on 2026-12-22.
func TestAWriteToAClosedUnixPeerReadsTheQueuedRefusal(t *testing.T) {
	err := &net.OpError{Op: "write", Net: "unix", Err: os.NewSyscallError("write", syscall.ENOTCONN)}
	if !writeSignalsClosedPeer(err) {
		t.Fatalf("%v is not taken for a closed peer", err)
	}
}
