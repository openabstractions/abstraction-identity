package fileid

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/winpath"
	"github.com/openabstractions/abstraction-identity/placetest"
)

// FinalPath keeps a folder name that ends in a dot: its reading of a file
// meets only that file's own name in SameName and SamePathName, also for a
// file opened through a junction. A plain folder's file reads as written.
func TestFinalPathKeepsANameThatEndsInADot(t *testing.T) {
	base, err := placetest.LongPath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(base, "plain")
	dotted := filepath.Join(base, "pack.")
	link := filepath.Join(base, "pack")
	for _, dir := range []string{plain, dotted} {
		if err := os.Mkdir(`\\?\`+dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(`\\?\`+filepath.Join(dir, "file"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := placetest.MountPoint(link, `\??\`+dotted+`\`, dotted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(link) })

	read := func(path string) (bare, final string) {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h := windows.Handle(f.Fd())
		if bare, err = winpath.FinalPath(h); err != nil {
			t.Fatal(err)
		}
		if final, err = FinalPath(h); err != nil {
			t.Fatal(err)
		}
		return bare, final
	}

	through := filepath.Join(link, "file")
	bare, final := read(through)
	if !SameName(bare, through) {
		t.Fatalf("fixture: SameName(%q, %q) is false; the test needs a bare reading that SameName joins with the junction path", bare, through)
	}
	if final != `\\?\`+filepath.Join(dotted, "file") {
		t.Fatalf("FinalPath through the junction = %q", final)
	}
	if SameName(final, through) || SamePathName(final, through) || SameName(final, CanonicalProgramPath(through)) {
		t.Fatalf("FinalPath %q matches the junction path %q", final, through)
	}
	if !SameName(final, `\\?\`+filepath.Join(dotted, "file")) {
		t.Fatalf("FinalPath %q does not meet its own verbatim spelling", final)
	}

	direct := filepath.Join(plain, "file")
	if _, final := read(direct); final != direct || !SameName(final, direct) || !SamePathName(final, direct) {
		t.Fatalf("FinalPath of a plain folder's file = %q, want %q", final, direct)
	}
}
