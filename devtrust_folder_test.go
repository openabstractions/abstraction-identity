package identity

import (
	"testing"
	"time"
)

// The first SetDevTrustFolder names the folder and a later one is ignored.
// An empty folder is no trust list: no key is listed, so a
// development-signed image reads as unsigned.
func TestDevTrustFolderFirstSetWinsAndEmptyTrustsNothing(t *testing.T) {
	devTrust.mu.Lock()
	savedConfigured, savedSet, savedFolder, savedKeys, savedUnwatched := devTrust.configured, devTrust.configuredSet, devTrust.folder, devTrust.keys, devTrust.unwatched
	devTrust.configured, devTrust.configuredSet, devTrust.keys, devTrust.read, devTrust.unwatched = "", false, nil, false, true
	devTrust.mu.Unlock()
	t.Cleanup(func() {
		devTrust.mu.Lock()
		devTrust.configured, devTrust.configuredSet, devTrust.folder = savedConfigured, savedSet, savedFolder
		devTrust.keys, devTrust.read, devTrust.unwatched = savedKeys, false, savedUnwatched
		devTrust.gen++
		devTrust.mu.Unlock()
	})

	SetDevTrustFolder("")
	SetDevTrustFolder(t.TempDir())
	if got := devTrustFolder(); got != "" {
		t.Fatalf("a second SetDevTrustFolder replaced the first: %q", got)
	}
	if keys, _ := DevTrustKeys(); len(keys) != 0 {
		t.Fatalf("an empty folder listed keys: %v", keys)
	}
	if _, ok := listedDevKey([]byte{1, 2, 3}, "windows", time.Now()); ok {
		t.Fatal("an empty folder trusted a development key")
	}
}
