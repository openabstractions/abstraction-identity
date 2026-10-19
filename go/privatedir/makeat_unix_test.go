//go:build linux || darwin

package privatedir

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// O7-DIR amendment: MakeAt needs a held parent no other account can rename
// entries in, at every level of a nested walk, and refuses a created folder
// it cannot prove is its own.
func TestMakeAtUnsharedParent(t *testing.T) {
	ctx := context.Background()
	mode := func(t *testing.T, dir string, m os.FileMode) {
		t.Helper()
		if err := os.Chmod(dir, m); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("group-writable parent", func(t *testing.T) {
		dir := t.TempDir()
		mode(t, dir, 0o770)
		if _, err := MakeAt(ctx, holdDir(t, dir), "x"); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("%v, want errors.ErrUnsupported", err)
		}
	})

	t.Run("sticky parent", func(t *testing.T) {
		dir := t.TempDir()
		mode(t, dir, os.ModeSticky|0o777)
		h, err := MakeAt(ctx, holdDir(t, dir), "x")
		if err != nil {
			t.Fatal(err)
		}
		h.Close()
	})

	t.Run("nested walk", func(t *testing.T) {
		parent := holdDir(t, t.TempDir())
		a, err := MakeAt(ctx, parent, "a")
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		mode(t, a.FileID().Path(), 0o770)
		if _, err := MakeAt(ctx, a, "b"); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("below a group-writable intermediate folder: %v", err)
		}
	})

	t.Run("swapped before open", func(t *testing.T) {
		dir := t.TempDir()
		target := t.TempDir()
		betweenMakeAndOpen = func(path string) {
			os.Remove(path)
			os.Symlink(target, path)
		}
		defer func() { betweenMakeAndOpen = nil }()
		if _, err := MakeAt(ctx, holdDir(t, dir), "x"); !errors.Is(err, ErrNotPrivate) {
			t.Fatalf("%v, want ErrNotPrivate", err)
		}
		if l, err := os.Lstat(filepath.Join(dir, "x")); err != nil || l.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the swapped entry was not left: %v %v", l, err)
		}
	})

	t.Run("parent of another account", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("giving a folder to another account needs root")
		}
		dir := t.TempDir()
		if err := os.Chown(dir, 4242, 4242); err != nil {
			t.Fatal(err)
		}
		if _, err := MakeAt(ctx, holdDir(t, dir), "x"); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("%v, want errors.ErrUnsupported", err)
		}
	})

	t.Run("inherited ACL", func(t *testing.T) {
		dir := t.TempDir()
		switch runtime.GOOS {
		case "linux":
			// A default ACL of the three base entries, in the kernel's
			// posix_acl_xattr form: version 2, then tag, perm and id.
			acl := binary.LittleEndian.AppendUint32(nil, 2)
			for _, e := range [][2]uint16{{0x01, 7}, {0x04, 0}, {0x20, 0}} {
				acl = binary.LittleEndian.AppendUint16(acl, e[0])
				acl = binary.LittleEndian.AppendUint16(acl, e[1])
				acl = binary.LittleEndian.AppendUint32(acl, 0xffffffff)
			}
			if err := unix.Setxattr(dir, "system.posix_acl_default", acl, 0); err != nil {
				t.Skipf("no default ACL on this file system: %v", err)
			}
		case "darwin":
			if out, err := exec.Command("chmod", "+a", "everyone deny add_file,directory_inherit", dir).CombinedOutput(); err != nil {
				t.Skipf("chmod +a: %v: %s", err, out)
			}
			// The parent's own extended ACL is refused before anything is made.
			if _, err := MakeAt(ctx, holdDir(t, dir), "x"); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("parent with an extended ACL: %v, want errors.ErrUnsupported", err)
			}
			return
		}
		if _, err := MakeAt(ctx, holdDir(t, dir), "x"); !errors.Is(err, ErrNotPrivate) {
			t.Fatalf("%v, want ErrNotPrivate", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "x")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the refused folder was left: %v", err)
		}
	})
}
