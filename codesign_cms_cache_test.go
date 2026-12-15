//go:build oa_identitytest

package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDetachedVerdictEndsWithItsCertificate: a cached trusted verdict is
// not given after its signer certificate's end; the signature is checked
// again and reads as unsigned.
func TestDetachedVerdictEndsWithItsCertificate(t *testing.T) {
	signer := newTestSigner(t, "OA Test Expiring")
	IdentityTestDevTrust(t, []DevKey{signer.DevKey("acme")})
	program := filepath.Join(t.TempDir(), "acme-tool")
	image := []byte("\x7fELF expiring fixture")
	if err := os.WriteFile(program, image, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program+DetachedSignatureSuffix, signer.Sign(t, image), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	now := signer.Cert.NotBefore.Add(signer.Cert.NotAfter.Sub(signer.Cert.NotBefore) / 2)
	if code, proof, _ := detachedCodeLeaf(f, "acme-tool", program+DetachedSignatureSuffix, now); proof != ProofBound || !code.Trusted {
		t.Fatalf("within the certificate's life: code %+v at %v", code, proof)
	}
	after := signer.Cert.NotAfter.Add(1)
	if code, proof, _ := detachedCodeLeaf(f, "acme-tool", program+DetachedSignatureSuffix, after); proof == ProofBound || code.Trusted {
		t.Fatalf("after the certificate's end: code %+v at %v", code, proof)
	}
}
