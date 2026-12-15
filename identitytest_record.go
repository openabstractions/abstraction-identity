//go:build oa_identitytest

package identity

import (
	"sync"
	"testing"
)

var identityTestRecordMu sync.Mutex

var identityTestImageRecordFailures = map[string]int{}

// IdentityTestFailImageRecord exists only with oa_identitytest. The next
// times captures of a process record for an image at path fail, as when the
// file at the path is not the running file during an update. It holds until
// cleanup.
func IdentityTestFailImageRecord(t testing.TB, path string, times int) {
	t.Helper()
	key := CanonicalProgramPath(path)
	identityTestRecordMu.Lock()
	identityTestImageRecordFailures[key] = times
	identityTestRecordMu.Unlock()
	t.Cleanup(func() {
		identityTestRecordMu.Lock()
		delete(identityTestImageRecordFailures, key)
		identityTestRecordMu.Unlock()
	})
}

// identityTestImageRecordFailure reports whether IdentityTestFailImageRecord
// fails this capture of imagePath.
func identityTestImageRecordFailure(imagePath string) bool {
	key := CanonicalProgramPath(imagePath)
	identityTestRecordMu.Lock()
	defer identityTestRecordMu.Unlock()
	if identityTestImageRecordFailures[key] <= 0 {
		return false
	}
	identityTestImageRecordFailures[key]--
	return true
}
