//go:build darwin || linux

package noreplace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestLinkRenameKeepsBothNamesOnRemoveError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the privileged test process can remove names in a read-only folder")
	}
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	from, to := filepath.Join(stage, "ready"), filepath.Join(dir, "published")
	if err := os.WriteFile(from, []byte("complete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stage, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(stage, 0o700); err != nil {
			t.Error(err)
		}
	})
	if err := linkRename(from, to); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the old name's refused removal returned %v", err)
	}
	original, err := os.Stat(from)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := os.Stat(to)
	if err != nil || !os.SameFile(original, linked) {
		t.Fatalf("the completed link was not left in place: %v", err)
	}
	if data, err := os.ReadFile(to); err != nil || string(data) != "complete" {
		t.Fatalf("the linked contents changed: %q, %v", data, err)
	}
}
