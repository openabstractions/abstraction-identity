package privatedir

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// physicalTempDir is a new temporary folder spelled without links. CheckFile
// and the link-refusing opens refuse every link on a path, and macOS's
// temporary folder lies below /var, a symbolic link to /private/var.
func physicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func holdDir(t *testing.T, dir string) fileid.Handle {
	t.Helper()
	h, err := fileid.Open(context.Background(), fileid.Self, dir, fileid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// O7-DIR: MakeAt makes a private folder under a held parent and returns it
// open; an occupied name, an unsafe name and a cancelled call make nothing.
func TestMakeAt(t *testing.T) {
	base := t.TempDir()
	parent := holdDir(t, base)
	ctx := context.Background()

	made, err := MakeAt(ctx, parent, "private")
	if err != nil {
		t.Fatal(err)
	}
	defer made.Close()
	if err := CheckDir(filepath.Join(base, "private")); err != nil {
		t.Fatalf("the made folder: %v", err)
	}
	if want, err := fileid.Resolve(ctx, fileid.Self, filepath.Join(base, "private"), fileid.Options{}); err != nil || !want.Equal(made.FileID()) {
		t.Fatalf("MakeAt returned %v, the name holds %v (%v)", made.FileID(), want, err)
	}
	// A folder below the made one, through its handle.
	if inner, err := MakeAt(ctx, made, "inner"); err != nil {
		t.Fatalf("MakeAt under a made folder: %v", err)
	} else {
		inner.Close()
	}

	occupied := filepath.Join(base, "occupied")
	if err := os.WriteFile(occupied, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MakeAt(ctx, parent, "occupied"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("occupied name: %v, want fs.ErrExist", err)
	}
	if got, _ := os.ReadFile(occupied); string(got) != "kept" {
		t.Fatalf("the occupied entry holds %q", got)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := MakeAt(cancelled, parent, "cancelled"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "cancelled")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a cancelled call made %v", err)
	}
	if _, err := MakeAt(ctx, parent, "a/b"); !errors.Is(err, fileid.ErrUnsafeName) {
		t.Fatalf("unsafe name: %v", err)
	}
	if _, err := MakeAt(ctx, fileid.Handle{}, "x"); !errors.Is(err, fileid.ErrNoFile) {
		t.Fatalf("zero parent: %v", err)
	}
}
