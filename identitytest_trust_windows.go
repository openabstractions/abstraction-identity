//go:build oa_identitytest && windows

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

var (
	identityTestTrustMu      sync.Mutex
	identityTestTrustSigners map[string]Code
	identityTestTrustKeys    map[string]string
	identityTestIssuerKeys   map[string]string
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

// IdentityTestPublisherKeys exists only with oa_identitytest. While
// IdentityTestTrust holds, a held file VerifyHeldFilePublisher reads whose
// SHA-256 is a key of keys also carries that P-06 publisher key. Every other
// injected file carries none, as IdentityTestTrust gives. It holds until
// cleanup.
func IdentityTestPublisherKeys(t testing.TB, keys map[string]string) {
	t.Helper()
	identityTestTrustKeys = keys
	t.Cleanup(func() { identityTestTrustKeys = nil })
}

// IdentityTestIssuerKeys exists only with oa_identitytest. It is
// IdentityTestPublisherKeys for the issuer key VerifyHeldFileSigner gives.
func IdentityTestIssuerKeys(t testing.TB, keys map[string]string) {
	t.Helper()
	identityTestIssuerKeys = keys
	t.Cleanup(func() { identityTestIssuerKeys = nil })
}

// identityTestKeys are the injected keys of the held image, if any.
func identityTestKeys(file windows.Handle) SignerKeys {
	publishers, issuers := identityTestTrustKeys, identityTestIssuerKeys
	if len(publishers)+len(issuers) == 0 || !testing.Testing() {
		return SignerKeys{}
	}
	h := sha256.New()
	_, err := io.Copy(h, io.NewSectionReader(heldFile(file), 0, 1<<40))
	//unchecked: the pointer is restored for a later reader of the handle; the positioned reads above do not depend on it
	windows.Seek(file, 0, io.SeekStart)
	if err != nil {
		return SignerKeys{}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return SignerKeys{Publisher: publishers[sum], Issuer: issuers[sum]}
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

var (
	identityTestFailMu       sync.Mutex
	identityTestFailingPaths []identityTestFailing
)

// identityTestFailing is one image whose next code checks fail.
type identityTestFailing struct {
	path  string
	times int
}

// identityTestFailingOf is the entry for path, nil when none. The caller
// holds identityTestFailMu.
func identityTestFailingOf(path string) *identityTestFailing {
	for i := range identityTestFailingPaths {
		if SamePathName(identityTestFailingPaths[i].path, path) {
			return &identityTestFailingPaths[i]
		}
	}
	return nil
}

// IdentityTestFailCodeCheck exists only with oa_identitytest. The next times
// code checks of the image at path fail as a check that could not be
// performed does, as when a scanner holds a freshly replaced file. It holds
// until cleanup.
func IdentityTestFailCodeCheck(t testing.TB, path string, times int) {
	t.Helper()
	identityTestFailMu.Lock()
	if entry := identityTestFailingOf(path); entry != nil {
		entry.times = times
	} else {
		identityTestFailingPaths = append(identityTestFailingPaths, identityTestFailing{path: path, times: times})
	}
	identityTestFailMu.Unlock()
	t.Cleanup(func() {
		identityTestFailMu.Lock()
		for i := range identityTestFailingPaths {
			if SamePathName(identityTestFailingPaths[i].path, path) {
				identityTestFailingPaths = append(identityTestFailingPaths[:i], identityTestFailingPaths[i+1:]...)
				break
			}
		}
		identityTestFailMu.Unlock()
	})
}

// identityTestCodeCheckFailure is the failure IdentityTestFailCodeCheck
// injects for imagePath, nil otherwise.
func identityTestCodeCheckFailure(imagePath string) error {
	identityTestFailMu.Lock()
	defer identityTestFailMu.Unlock()
	entry := identityTestFailingOf(imagePath)
	if entry == nil || entry.times <= 0 {
		return nil
	}
	entry.times--
	return errors.New("oa_identitytest: the code check could not be performed")
}

// IdentityTestCodeCheckFailuresLeft exists only with oa_identitytest. It
// reports how many failures IdentityTestFailCodeCheck still holds for path, so
// a test counts the code checks a caller performed.
func IdentityTestCodeCheckFailuresLeft(path string) int {
	identityTestFailMu.Lock()
	defer identityTestFailMu.Unlock()
	if entry := identityTestFailingOf(path); entry != nil {
		return entry.times
	}
	return 0
}

var identityTestImageReadFailures = map[string]int{}

// IdentityTestFailImageRead exists only with oa_identitytest. The next times
// readings of a process record's image file at path fail as a file that
// cannot be opened now does. It holds until cleanup.
func IdentityTestFailImageRead(t testing.TB, path string, times int) {
	t.Helper()
	key := CanonicalProgramPath(path)
	identityTestFailMu.Lock()
	identityTestImageReadFailures[key] = times
	identityTestFailMu.Unlock()
	t.Cleanup(func() {
		identityTestFailMu.Lock()
		delete(identityTestImageReadFailures, key)
		identityTestFailMu.Unlock()
	})
}

// identityTestImageReadFailure reports whether IdentityTestFailImageRead
// fails this reading of imagePath.
func identityTestImageReadFailure(imagePath string) bool {
	key := CanonicalProgramPath(imagePath)
	identityTestFailMu.Lock()
	defer identityTestFailMu.Unlock()
	if identityTestImageReadFailures[key] <= 0 {
		return false
	}
	identityTestImageReadFailures[key]--
	return true
}
