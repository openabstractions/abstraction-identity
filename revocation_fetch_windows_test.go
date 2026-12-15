package identity

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// A revoked answer names the signer by its leaf's keys, as WinVerifyTrust's
// provider state gives them for CERT_E_REVOKED. An answer with no leaf
// names nobody.
func TestFetchHeldFileRevocationNamesRevokedLeaf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper.exe")
	if err := os.WriteFile(path, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	leaf := trustSigner{publisherKey: "authenticode-dn-sha256:" + strings.Repeat("a", 64), issuerKey: "authenticode-issuer-dn-sha256:" + strings.Repeat("b", 64)}
	previous := winTrustCall
	t.Cleanup(func() { winTrustCall = previous })
	answer, answerErr := leaf, error(syscall.Errno(certERevoked))
	winTrustCall = func(_ uint32, _ unsafe.Pointer, revocation revocationMode) (trustSigner, error) {
		if revocation != revokeFetch {
			t.Fatalf("revocation mode %v, want an online fetch", revocation)
		}
		return answer, answerErr
	}
	keys, state, err := FetchHeldFileRevocation(f)
	if err != nil || state != RevocationRevoked || keys != (SignerKeys{Publisher: leaf.publisherKey, Issuer: leaf.issuerKey}) {
		t.Fatalf("revoked leaf = %+v %d %v", keys, state, err)
	}
	answer, answerErr = trustSigner{}, syscall.Errno(certERevoked)
	if keys, state, _ := FetchHeldFileRevocation(f); state != RevocationUnknown || keys != (SignerKeys{}) {
		t.Fatalf("an answer without a leaf named %+v %d", keys, state)
	}
	answer, answerErr = leaf, nil
	if _, state, _ := FetchHeldFileRevocation(f); state != RevocationGood {
		t.Fatalf("an accepted signature answered %d", state)
	}
}

// A file that carries our leaf but whose digest does not verify leaves its
// signer unknown: only a chain the same call reports revoked revokes.
func TestRevokedAnswerNeedsRevokedChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper.exe")
	if err := os.WriteFile(path, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	previous := winTrustCall
	t.Cleanup(func() { winTrustCall = previous })
	leaf := trustSigner{publisherKey: "authenticode-dn-sha256:" + strings.Repeat("a", 64), issuerKey: "authenticode-issuer-dn-sha256:" + strings.Repeat("b", 64)}
	winTrustCall = func(uint32, unsafe.Pointer, revocationMode) (trustSigner, error) {
		return leaf, syscall.Errno(trustEBadDigest)
	}
	if _, state, _ := FetchHeldFileRevocation(f); state != RevocationUnknown {
		t.Fatalf("a bad digest answered %d, want unknown", state)
	}
}
