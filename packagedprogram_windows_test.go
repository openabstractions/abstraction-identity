//go:build windows

package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// Ruling 40's second addendum: an app execution alias on this machine, the
// form the Microsoft Store puts Python on the program search path in, names
// the packaged program it starts, and PackagedProgram names that program's
// family whether it is given the alias or the program's own path. A file
// that is no alias and lies in no package names none.
func TestPackagedProgramReadsAppExecutionAliases(t *testing.T) {
	// The account's own profile: the test run gives the person's folders
	// scratch copies.
	profile, err := windows.GetCurrentProcessToken().GetUserProfileDirectory()
	if err != nil {
		t.Skipf("no profile folder: %v", err)
	}
	folder := filepath.Join(profile, "AppData", "Local", "Microsoft", "WindowsApps")
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Skipf("no app execution aliases: %v", err)
	}
	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".exe") {
			continue
		}
		alias := filepath.Join(folder, e.Name())
		target, ok := appExecLinkTarget(alias)
		if !ok {
			continue
		}
		family, ok := PackageFamily(filepath.Base(filepath.Dir(target)))
		if !ok {
			continue
		}
		direct, ok, _ := PackagedProgram(target)
		if !ok {
			// A redirector whose package this account has no install folder
			// for names no program.
			continue
		}
		if direct != PackagedProgramPrefix+family {
			t.Errorf("%s: %s, want %s", target, direct, PackagedProgramPrefix+family)
		}
		if got, ok, _ := PackagedProgram(alias); !ok || got != direct {
			t.Errorf("alias %s: %q %t, want %s", alias, got, ok, direct)
		}
		checked++
	}
	if checked == 0 {
		t.Skip("no app execution alias here starts an installed package's program")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := PackagedProgram(self); ok {
		t.Fatalf("an unpackaged program names %s", got)
	}
	if _, ok := appExecLinkTarget(self); ok {
		t.Fatal("an ordinary file read as an alias")
	}
}
