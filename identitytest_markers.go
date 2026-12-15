//go:build oa_identitytest

package identity

import (
	"os"
	"sync"
	"testing"
)

var identityTestMarkerMu sync.Mutex

// IdentityTestFailMarkerRead exists only with oa_identitytest. The next
// times reads of the image markers of the file at path fail as an open of a
// file an updater or a scanner holds does, until t ends. A reading already kept
// for the unchanged file is not read again and does not fail.
func IdentityTestFailMarkerRead(t testing.TB, path string, times int) {
	t.Helper()
	left := times
	fails := func(program string) error {
		identityTestMarkerMu.Lock()
		defer identityTestMarkerMu.Unlock()
		if left <= 0 || !SamePathName(program, path) {
			return nil
		}
		left--
		return &os.PathError{Op: "open", Path: program, Err: identityTestHeld}
	}
	markerReadFails.Store(&fails)
	t.Cleanup(func() { markerReadFails.Store(nil) })
}
