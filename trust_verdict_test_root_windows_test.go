package identity

import (
	"syscall"
	"testing"
)

// A signature under a test root reads as invalid with its own status, so the
// untrusted-root rule that admits a development signature never admits it.
func TestTestRootIsNotTheUntrustedRootRung(t *testing.T) {
	status, proof := trustVerdict(syscall.Errno(certEUntrustedTestRoot))
	if status == StatusUntrustedRoot || proof != ProofInvalid {
		t.Fatalf("a test root reads as %q, %v", status, proof)
	}
	if err := RuntimeImageAdmits(Code{Status: status}, proof, nil, RuntimeImageRule{Untrusted: func() error { return nil }}); err == nil {
		t.Fatal("the runtime rule admitted a signature under a test root")
	}
	if status, _ := trustVerdict(syscall.Errno(certEUntrustedRoot)); status != StatusUntrustedRoot {
		t.Fatalf("an untrusted root reads as %q", status)
	}
}
