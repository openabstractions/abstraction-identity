//go:build unix

package trustedpath

import (
	"os"
	"path/filepath"
	"testing"
)

// A path whose folders and file root owns and alone can write passes; a
// group-writable folder, a world-writable file or a link anywhere fails.
func TestCheckFileWalksFromRootWithoutLinks(t *testing.T) {
	program := rootProgram(t)
	if err := CheckExecutable(program, MachineOwners()); err != nil {
		t.Fatal("root-owned program refused:", err)
	}
	if info, err := os.Lstat("/bin"); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if CheckExecutable(filepath.Join("/bin", filepath.Base(program)), MachineOwners()) == nil {
			t.Fatal("a path through a link passed")
		}
	}
	dir := t.TempDir()
	saved := walkRoot
	t.Cleanup(func() { walkRoot = saved })
	walkRoot = dir
	owners := Owners{Account: true}
	folder := filepath.Join(dir, "tools")
	file := filepath.Join(folder, "helper")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(file, owners); err != nil {
		t.Fatal("an owned path refused:", err)
	}
	if CheckFile(file, MachineOwners()) == nil {
		t.Fatal("a path root does not own passed")
	}
	if err := os.Chmod(file, 0o757); err != nil {
		t.Fatal(err)
	}
	if CheckFile(file, owners) == nil {
		t.Fatal("a world-writable file passed")
	}
	if err := os.Chmod(file, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o775); err != nil {
		t.Fatal(err)
	}
	if CheckFile(file, owners) == nil {
		t.Fatal("a group-writable folder passed")
	}
	if err := os.Chmod(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	if CheckFile(filepath.Join(link, "helper"), owners) == nil {
		t.Fatal("a path through a link passed")
	}
}

// rootProgram is a regular program file root owns under /usr/bin, with no
// link in its path.
func rootProgram(t *testing.T) string {
	t.Helper()
	for _, program := range []string{"/usr/bin/dpkg", "/usr/bin/gnutrue", "/usr/bin/true", "/usr/bin/rpm"} {
		if info, err := os.Lstat(program); err == nil && info.Mode().IsRegular() {
			return program
		}
	}
	t.Skip("no regular root-owned program in /usr/bin")
	return ""
}
