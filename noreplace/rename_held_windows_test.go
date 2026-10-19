//go:build windows

package noreplace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// openForMove opens path with DELETE and read access, sharing read and
// delete, as a caller of RenameHeldNew does.
func openForMove(t *testing.T, path string) *os.File {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.DELETE|windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(h), path)
	return f
}

// Test 10 of ruling 2026-12-06 comfy-plugin-upgrade: an existing destination
// is refused, and the held object moves after its old name is reused.
func TestRenameHeldNewMovesTheHeldObject(t *testing.T) {
	dir := t.TempDir()
	old, aside, taken, to := filepath.Join(dir, "old"), filepath.Join(dir, "aside"), filepath.Join(dir, "taken"), filepath.Join(dir, "sub", "moved")
	for path, body := range map[string]string{old: "held", taken: "someone else's"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	held := openForMove(t, old)
	defer held.Close()
	var pathErr *fs.PathError
	if err := RenameHeldNew(held, taken); !errors.Is(err, fs.ErrExist) || !errors.As(err, &pathErr) || pathErr.Path != taken {
		t.Fatalf("an occupied destination answered %v", err)
	}
	if err := os.Rename(old, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("new file at the old name"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameHeldNew(held, to); err != nil {
		t.Fatal(err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{to: "held", old: "new file at the old name", taken: "someone else's"} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("%s holds %q, %v; want %q", path, data, err, want)
		}
	}
	if _, err := os.Lstat(aside); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the held object stayed at its interim name: %v", err)
	}
}
