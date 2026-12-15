//go:build windows

package listen

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// The runtime check reads the image the proven process runs: a file at the
// program's path with another file identity is refused, and the file with
// the proven identity is read.
func TestRuntimeCheckReadsTheProvenImage(t *testing.T) {
	dir := t.TempDir()
	program, other := filepath.Join(dir, "openabstractions.exe"), filepath.Join(dir, "other.exe")
	for _, p := range []string{program, other} {
		if err := os.WriteFile(p, []byte("MZ runtime "+p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	key := func(p string) string {
		k, err := identity.FileKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, _, _, err := verifyRuntimeImage(program, runtimePeer{imageKey: key(other), keyKnown: true})
	if !errors.Is(err, errOtherRuntimeImage) {
		t.Fatalf("a file other than the proven image was read as the runtime: %v", err)
	}
	if _, _, _, err := verifyRuntimeImage(program, runtimePeer{imageKey: key(program), keyKnown: true}); err != nil {
		t.Fatalf("the proven image was not read: %v", err)
	}
}
