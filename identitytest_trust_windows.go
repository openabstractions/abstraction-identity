//go:build oa_identitytest && windows

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

var (
	identityTestTrustMu      sync.Mutex
	identityTestTrustSigners map[string]Code
)

// IdentityTestTrust exists only with oa_identitytest. It is the injected
// trust anchor of tagged tests: a peer whose image file's SHA-256 (lowercase
// hex) is a key of signers carries that Code, trusted at ProofBound, as if
// Windows had accepted its signature, and so does such a file VerifyHeldFile
// reads. Every other image keeps Windows' own verdict. The binding, the held image, the path checks and everything
// derived from the Code (PublisherSubject, ClassifyProgram) stay the
// production code. It holds until cleanup; overlapping use refuses.
func IdentityTestTrust(t testing.TB, signers map[string]Code) {
	t.Helper()
	if !identityTestTrustMu.TryLock() {
		t.Fatal("identitytest: trust anchor already in use")
		return
	}
	copied := map[string]Code{}
	for hash, code := range signers {
		code.Trusted, code.Status = true, "valid (oa_identitytest trust anchor)"
		copied[hash] = code
	}
	identityTestTrustSigners = copied
	t.Cleanup(func() { identityTestTrustSigners = nil; identityTestTrustMu.Unlock() })
}

// identityTestTrust hashes the held image through its own handle and
// answers the injected Code for a listed hash.
func identityTestTrust(file windows.Handle) (Code, bool) {
	signers := identityTestTrustSigners
	if len(signers) == 0 || !testing.Testing() {
		return Code{}, false
	}
	h := sha256.New()
	_, err := io.Copy(h, io.NewSectionReader(heldFile(file), 0, 1<<40))
	//unchecked: the pointer is restored for a later reader of the handle; the positioned reads above do not depend on it
	windows.Seek(file, 0, io.SeekStart)
	if err != nil {
		return Code{}, false
	}
	code, ok := signers[hex.EncodeToString(h.Sum(nil))]
	return code, ok
}
