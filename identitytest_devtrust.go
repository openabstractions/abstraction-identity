//go:build oa_identitytest

package identity

import "testing"

// IdentityTestDevTrust exists only with oa_identitytest. It makes keys the
// machine's development trust list until cleanup, read without the
// administrator-only folder check a test folder cannot pass, and moves the
// list generation as a change would. Verification, the leaf and validity
// checks and everything derived from the Code stay the production code.
// The returned function replaces the list again.
func IdentityTestDevTrust(t testing.TB, keys []DevKey) func([]DevKey) {
	t.Helper()
	set := func(keys []DevKey) {
		devTrust.mu.Lock()
		devTrust.folder, devTrust.keys, devTrust.read, devTrust.unwatched = devTrust.configured, keys, true, false
		devTrust.gen++
		devTrust.mu.Unlock()
	}
	set(keys)
	t.Cleanup(func() { set(nil); SetDevTrustWatched(false) })
	return set
}
