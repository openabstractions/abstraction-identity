//go:build windows

package identity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// A closed, unchanged file is hashed once per content: a failed read is not
// kept, a rewrite reads again, and a file a writer holds is read every time.
func TestAHeldDigestIsReadOncePerContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program.exe")
	if err := os.WriteFile(path, []byte("first content"), 0o600); err != nil {
		t.Fatal(err)
	}
	reads := 0
	heldDigestOf(t, path, &reads, "")
	if got := heldDigestOf(t, path, &reads, "first"); got != "first" || reads != 2 {
		t.Fatal("the read after a failed one", got, reads)
	}
	if got := heldDigestOf(t, path, &reads, "unread"); got != "first" || reads != 2 {
		t.Fatal("an unchanged file was read again", got, reads)
	}
	if err := os.WriteFile(path, []byte("second content, longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := heldDigestOf(t, path, &reads, "second"); got != "second" || reads != 3 {
		t.Fatal("a rewritten file was not read again", got, reads)
	}
	writer, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if got := heldDigestOf(t, path, &reads, "written"); got != "written" || reads != 4 {
		t.Fatal("a file a writer holds answered a kept digest", got, reads)
	}
}

// A file's last journal record is a close only once the handle that changed
// it closed: until then a kept digest is not reused.
func TestAFileChangedThroughAnOpenHandleIsNotClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program.exe")
	if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	closed := func() bool {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, closed, err := fileid.FileChange(windows.Handle(f.Fd()))
		if err != nil {
			t.Skip("the volume keeps no change journal:", err)
		}
		return closed
	}
	if !closed() {
		t.Fatal("a written and closed file reads open")
	}
	writer, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteAt([]byte("C"), 0); err != nil {
		t.Fatal(err)
	}
	if closed() {
		writer.Close()
		t.Fatal("a file changed through a handle still open reads closed")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if !closed() {
		t.Fatal("the file reads open after its writer closed")
	}
}
