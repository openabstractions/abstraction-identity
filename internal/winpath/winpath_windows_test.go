package winpath

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A short-name path through a folder whose name ends in a dot expands to a
// spelling that still names that folder, never its dotless neighbour.
func TestLongKeepsAFolderWhoseNameEndsInADot(t *testing.T) {
	base := filepath.Join(t.TempDir(), "a folder with a long name")
	for _, name := range []string{"x", "x."} {
		if err := os.MkdirAll(`\\?\`+filepath.Join(base, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	short := shortPath(t, base)
	got, err := Long(`\\?\` + filepath.Join(short, "x."))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, `\\?\`) || !strings.HasSuffix(got, `\x.`) {
		t.Fatalf("Long gave %q, which Win32 reads as the folder x", got)
	}
	if got, err := Long(filepath.Join(short, "x")); err != nil || strings.HasPrefix(got, `\\?\`) || strings.Contains(got, "~") {
		t.Fatalf("an ordinary path: %q %v", got, err)
	}
}

func shortPath(t *testing.T, path string) string {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Skipf("this volume gives no short names: %v", err)
	}
	short := windows.UTF16ToString(buf[:n])
	if !strings.Contains(short, "~") {
		t.Skip("this volume gives no short names")
	}
	return short
}
