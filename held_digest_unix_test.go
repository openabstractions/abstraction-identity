//go:build unix

package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// On Unix a digest is read again on every hold, an unchanged file included.
func TestAHeldDigestIsReadEveryTimeOnUnix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	reads := 0
	heldDigestOf(t, path, &reads, "first")
	if got := heldDigestOf(t, path, &reads, "again"); got != "again" || reads != 2 {
		t.Fatal("an unchanged file answered a kept digest", got, reads)
	}
}
