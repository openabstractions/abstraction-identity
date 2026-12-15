package identity

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

// TestSigntoolAndOpensslDetachedSignaturesVerify checks the checked-in
// signatures made by openssl cms (ECDSA, signed attributes) and signtool /p7
// (RSA, no signed attributes) against their files, and refuses a changed
// file, a foreign signature and attribute-less content that starts as a
// DER SET.
func TestSigntoolAndOpensslDetachedSignaturesVerify(t *testing.T) {
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join("testdata", "cms", name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	verify := func(content, sig []byte) error {
		first := byte(0)
		if len(content) > 0 {
			first = content[0]
		}
		_, err := VerifyDetachedSignature(sig, sha256.Sum256(content), first)
		return err
	}
	for _, c := range []struct{ file, subject string }{
		{"openssl-ecdsa.bin", "CN=OA Test Signer ECDSA"},
		{"signtool-rsa.bin", "CN=OA Test Signer RSA"},
	} {
		content, sig := read(c.file), read(c.file+".p7s")
		first := content[0]
		cert, err := VerifyDetachedSignature(sig, sha256.Sum256(content), first)
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if cert.Subject.String() != c.subject {
			t.Fatalf("%s: signer %q, want %q", c.file, cert.Subject, c.subject)
		}
		changed := append(append([]byte(nil), content...), '!')
		if verify(changed, sig) == nil {
			t.Fatalf("%s: a changed file verified", c.file)
		}
	}
	if verify(read("openssl-ecdsa.bin"), read("signtool-set.bin.p7s")) == nil {
		t.Fatal("another file's signature verified")
	}
	if err := verify(read("signtool-set.bin"), read("signtool-set.bin.p7s")); err == nil {
		t.Fatal("attribute-less signature over content starting 0x31 verified")
	}
	if _, err := VerifyDetachedSignature(make([]byte, MaxDetachedSignatureBytes+1), [32]byte{}, 0); err == nil {
		t.Fatal("an oversized signature verified")
	}
}
