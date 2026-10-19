package fileid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// /var is a link to /private/var on macOS. A program reached through it and
// the kernel's /private spelling are one canonical name, for an existing
// program and for one not yet installed.
func TestCanonicalProgramPathResolvesPrivateLinks(t *testing.T) {
	dir, err := os.MkdirTemp("/var/tmp", "oa-canonical-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	program := filepath.Join(dir, "app")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	real := "/private" + program
	for _, path := range []string{program, real} {
		if got := CanonicalProgramPath(path); got != real {
			t.Errorf("CanonicalProgramPath(%q) = %q, want %q", path, got, real)
		}
	}
	missing := filepath.Join(dir, "later", "app")
	if got := CanonicalProgramPath(missing); got != "/private"+missing {
		t.Errorf("CanonicalProgramPath(%q) = %q", missing, got)
	}
	for path, want := range map[string]string{"/tmp/x": "/private/tmp/x", "/etc": "/private/etc", "/variable/x": "/variable/x", "/Applications/A.app": "/Applications/A.app"} {
		if got := CanonicalProgramPath(path); got != want {
			t.Errorf("CanonicalProgramPath(%q) = %q, want %q", path, got, want)
		}
	}
	if !strings.HasPrefix(NormalizeSubjectProgram(program), "/private/var/") {
		t.Errorf("subject spelling kept the /var link: %q", NormalizeSubjectProgram(program))
	}
}

// A same-user program that swaps a folder in its own path for a link into
// another app's folder keeps its own spelling: the subject never takes the
// other app's path.
func TestCanonicalProgramPathKeepsASwappedLinkSpelling(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "app"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(root, "own")
	if err := os.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	swapped := filepath.Join(own, "bin")
	if err := os.Symlink(other, swapped); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(swapped, "app")
	target := NormalizeSubjectProgram(filepath.Join(other, "app"))
	got := NormalizeSubjectProgram(program)
	if got == target {
		t.Fatalf("a swapped link took on the target's subject %q", target)
	}
	if want := privateProgramPath(program); got != want {
		t.Fatalf("NormalizeSubjectProgram(%q) = %q, want %q", program, got, want)
	}
}
