package noreplace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A file moves to a free name; an existing target is refused with
// fs.ErrExist and both files keep their bytes.
func TestRenameNewNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "a.part"), filepath.Join(dir, "a")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNew(from, to); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(to); err != nil || string(data) != "new" {
		t.Fatalf("moved %q %v", data, err)
	}
	if _, err := os.Stat(from); !os.IsNotExist(err) {
		t.Fatalf("the temporary name stayed: %v", err)
	}
	if err := os.WriteFile(from, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNew(from, to); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("an existing target: %v", err)
	}
	if data, _ := os.ReadFile(to); string(data) != "new" {
		t.Fatalf("the existing file was replaced: %q", data)
	}
	if data, _ := os.ReadFile(from); string(data) != "second" {
		t.Fatalf("the refused file changed: %q", data)
	}
}

func TestRenameNewKeepsOccupiedFolders(t *testing.T) {
	for _, full := range []bool{false, true} {
		name := "empty"
		if full {
			name = "full"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			from, to := filepath.Join(dir, "stage"), filepath.Join(dir, "live")
			for _, folder := range []string{from, to} {
				if err := os.Mkdir(folder, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(to)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(from, "from.txt"), []byte("staged"), 0o600); err != nil {
				t.Fatal(err)
			}
			if full {
				if err := os.WriteFile(filepath.Join(to, "to.txt"), []byte("kept"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := RenameNew(from, to); err == nil {
				t.Fatal("move into an occupied folder succeeded")
			}
			after, err := os.Lstat(to)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("the occupied folder changed identity: %v", err)
			}
			data, err := os.ReadFile(filepath.Join(from, "from.txt"))
			if err != nil || string(data) != "staged" {
				t.Fatalf("the staged contents changed: %q, %v", data, err)
			}
			if full {
				data, err = os.ReadFile(filepath.Join(to, "to.txt"))
				if err != nil || string(data) != "kept" {
					t.Fatalf("the occupied contents changed: %q, %v", data, err)
				}
			} else if entries, err := os.ReadDir(to); err != nil || len(entries) != 0 {
				t.Fatalf("the empty folder changed: %v, %v", entries, err)
			}
		})
	}
}
