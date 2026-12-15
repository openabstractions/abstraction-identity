//go:build windows

package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A Store package installed on this machine, reached through its app
// execution alias, is read through the real package root and origin
// readers: its family is the installed package's, and a process of its
// program and the held file give one address.
func TestOneAddressForAnInstalledStorePackage(t *testing.T) {
	profile, err := windows.GetCurrentProcessToken().GetUserProfileDirectory()
	if err != nil {
		t.Skipf("no profile folder: %v", err)
	}
	folder := filepath.Join(profile, "AppData", "Local", "Microsoft", "WindowsApps")
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Skipf("no app execution aliases: %v", err)
	}
	checked, packages := 0, 0
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".exe") {
			continue
		}
		target, ok := appExecLinkTarget(filepath.Join(folder, e.Name()))
		if !ok {
			continue
		}
		full := filepath.Base(filepath.Dir(target))
		family, ok := PackageFamily(full)
		if !ok {
			continue
		}
		packages++
		installed, ok, _ := InstalledPackageFamily(target)
		if !ok {
			// A package outside the OS package root or without a Store,
			// Enterprise or System origin is named by its path.
			continue
		}
		if installed != family {
			t.Errorf("%s: installed family %q, want %q", target, installed, family)
		}
		peer := &Peer{Path: attr("path", target, ProofBound, "fixture"), Package: attr("package", full, ProofSigned, "fixture")}
		facts, err := FactsOfPeer(peer, ProofBound)
		if err != nil {
			t.Fatal(err)
		}
		asking, okAsking := ProgramAddress(facts)
		saving, okSaving := ProgramAddress(FactsOfHeldFile(nil, target, Code{}, ProofNone))
		if !okAsking || !okSaving || asking != saving {
			t.Errorf("%s: process %q, held file %q", target, asking, saving)
		}
		checked++
	}
	if packages == 0 {
		t.Skip("no package with an app execution alias is installed here")
	}
	if checked == 0 {
		t.Fatalf("none of %d installed packages reached through an alias reads as installed in the OS package root with a Store, Enterprise or System origin", packages)
	}
}

// The package address needs the program's image read: a package program
// whose image cannot be opened is named by its path.
func TestPackageAddressNeedsTheImageRead(t *testing.T) {
	root := subjectProgramDir(t)
	const full = "OpenAI.Codex_26.1218.14179.0_x64__2p2nqsd0c76g0"
	folder := filepath.Join(root, "WindowsApps", full)
	saved, savedRooted, savedSigned := packageInstallPath, packageRooted, packageSigned
	t.Cleanup(func() { packageInstallPath, packageRooted, packageSigned = saved, savedRooted, savedSigned })
	packageInstallPath = func(name string) (string, error) {
		if name == full {
			return folder, nil
		}
		return "", os.ErrNotExist
	}
	packageRooted = func(f string) (bool, error) {
		return SamePathName(filepath.Dir(f), filepath.Join(root, "WindowsApps")), nil
	}
	packageSigned = func(string) (bool, error) { return true, nil }
	program := filepath.Join(folder, "app", "resources", "codex.exe")
	if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("MZ fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(program)
	if err != nil {
		t.Fatal(err)
	}
	// Opened with no sharing: no other open of the image succeeds.
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	got, ok := ProgramAddress(ProgramFacts{Path: program, Package: full, PackageRooted: true, PackageSigned: true})
	if !ok || got != CanonicalProgramPath(program) {
		t.Fatalf("a package program whose image cannot be read is named %q", got)
	}
}
