package fileid

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/openabstractions/abstraction-identity/placetest"
)

func TestSameNameReadsEverySpellingWin32Opens(t *testing.T) {
	long := filepath.Join(t.TempDir(), "A Long Folder Name", "program.exe")
	if err := os.MkdirAll(filepath.Dir(long), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(long, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	spellings := map[string]string{
		"verbatim":       `\\?\` + long,
		"letter case":    filepath.Join(filepath.Dir(long), "PROGRAM.EXE"),
		"forward slash":  filepath.ToSlash(long),
		"trailing dot":   long + ".",
		"trailing space": long + " ",
	}
	if short, err := placetest.ShortName(long); err == nil {
		spellings["8.3 alias"] = short
	} else {
		t.Log("no 8.3 alias on this volume:", err)
	}
	for name, spelling := range spellings {
		if !SameName(spelling, long) || NameKey(spelling) != NameKey(long) {
			t.Errorf("%s: SameName(%q, %q) is false", name, spelling, long)
		}
		if same, err := SamePath(spelling, long); err != nil || !same {
			t.Errorf("%s: SamePath(%q, %q) = %v, %v", name, spelling, long, same, err)
		}
	}
	if SameName(`\\?\`+long+".", long) {
		t.Error("a verbatim name with a trailing dot is another name")
	}
	if same, err := SamePath(`\\localhost\C$\Windows`, `C:\Windows`); err == nil || same {
		t.Errorf("SamePath of a share and a drive path = %v, %v; want a refusal", same, err)
	}
}
