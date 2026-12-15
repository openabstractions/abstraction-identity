//go:build oa_identitytest && linux

package identity

import (
	"io"
	"os"
	"testing"
)

// TestLinuxVerifyHeldFileReadsTheDetachedSignature: a held program signed by
// a listed certificate is bound to that publisher, the caller's file offset
// stays where it was, a missing signature is unsigned, and an existing
// signature that cannot be read or a held file without a path is an error.
func TestLinuxVerifyHeldFileReadsTheDetachedSignature(t *testing.T) {
	signer := newTestSigner(t, "OA Test Developer")
	IdentityTestDevTrust(t, []DevKey{signer.DevKey("acme")})
	program, image := homeProgram(t, "acme-tool", []byte("held"))
	f, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if code, proof, err := VerifyHeldFile(f, nil); err != nil || proof != ProofUnsigned || code.Trusted {
		t.Fatalf("without a signature: %+v %v %v", code, proof, err)
	}
	writeSignature(t, program, signer.Sign(t, image))
	if _, err := f.Seek(7, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	code, proof, err := VerifyHeldFile(f, nil)
	if err != nil || proof != ProofBound || !code.Trusted || code.DevPublisher != "acme" {
		t.Fatalf("signed by a listed certificate: %+v %v %v", code, proof, err)
	}
	if at, _ := f.Seek(0, io.SeekCurrent); at != 7 {
		t.Fatalf("the caller's offset moved to %d", at)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(program+DetachedSignatureSuffix, 0); err != nil {
			t.Fatal(err)
		}
		if code, proof, err := VerifyHeldFile(f, nil); err == nil {
			t.Fatalf("an unreadable signature answered %+v %v", code, proof)
		}
		_ = os.Chmod(program+DetachedSignatureSuffix, 0o600)
	}
	if err := os.Remove(program); err != nil {
		t.Fatal(err)
	}
	if code, proof, err := VerifyHeldFile(f, nil); err == nil {
		t.Fatalf("a held file with no path answered %+v %v", code, proof)
	}
}
