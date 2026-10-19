//go:build oa_identitytest && windows

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestVerifyHeldFilePublisherNeverUsesIdentityTestTrust(t *testing.T) {
	path := signedGit(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := openSignatureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, key, err := VerifyHeldFilePublisher(f, nil); err != nil || key == "" {
		t.Fatalf("embedded signer control: %q %v", key, err)
	}
	digest := sha256.Sum256(data)
	const injected = "Inert test signer"
	IdentityTestTrust(t, map[string]Code{hex.EncodeToString(digest[:]): {Subject: injected}})
	code, proof, key, err := VerifyHeldFilePublisher(f, nil)
	if err != nil || proof != ProofBound || !code.Trusted || code.Subject != injected || key != "" {
		t.Fatalf("test anchor = %+v %v %q %v", code, proof, key, err)
	}
}
