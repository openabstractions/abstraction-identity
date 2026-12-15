//go:build windows

package listen

import (
	"os"
	"path/filepath"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// Setup renames the runtime's image while a client checks it. The rename
// succeeds, and the check still judges the image that ran.
func TestRuntimeImageRenamesDuringTheCheck(t *testing.T) {
	dir := t.TempDir()
	program := filepath.Join(dir, "runtime.exe")
	if err := os.WriteFile(program, []byte("the image that ran"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.FileKeyOf(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	saved := verifyHeldRuntime
	t.Cleanup(func() { verifyHeldRuntime = saved })
	var renameErr error
	var judged string
	verifyHeldRuntime = func(held *os.File) (identity.Code, identity.Proof, bool, error) {
		renameErr = os.Rename(program, filepath.Join(dir, "runtime.old"))
		if err := os.WriteFile(program, []byte("the next image"), 0o600); err != nil {
			t.Error(err)
		}
		b := make([]byte, 64)
		n, _ := held.ReadAt(b, 0)
		judged = string(b[:n])
		return identity.Code{}, identity.ProofUnsigned, false, nil
	}
	if _, _, _, err := verifyRuntimeImage(program, runtimePeer{imageKey: key, keyKnown: true}); err != nil {
		t.Fatal(err)
	}
	if renameErr != nil {
		t.Fatalf("Setup could not rename the image during the check: %v", renameErr)
	}
	if judged != "the image that ran" {
		t.Fatalf("the check judged %q", judged)
	}
}
