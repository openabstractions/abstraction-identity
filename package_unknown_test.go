package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A package fact that cannot be read is not known now. A read that fails
// once and then answers gives the program the address a clean read gives.
// A read that keeps failing names no subject on either side, and the next
// read that answers gives the same address.
func TestUnreadPackageFactIsNotKnownNow(t *testing.T) {
	root := subjectProgramDir(t)
	const full = "OpenAI.Codex_26.1218.14179.0_x64__2p2nqsd0c76g0"
	const want = "msix:OpenAI.Codex_2p2nqsd0c76g0"
	folder := filepath.Join(root, "WindowsApps", full)
	program := filepath.Join(folder, "app", "resources", "codex.exe")
	if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("MZ fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved, savedRooted, savedSigned := packageInstallPath, packageRooted, packageSigned
	t.Cleanup(func() { packageInstallPath, packageRooted, packageSigned = saved, savedRooted, savedSigned })
	failures := 0
	unread := errors.New("fixture: the package cannot be read now")
	fail := func() error {
		if failures > 0 {
			failures--
			return unread
		}
		return nil
	}
	packageInstallPath = func(name string) (string, error) {
		if err := fail(); err != nil {
			return "", err
		}
		if name == full {
			return folder, nil
		}
		return "", os.ErrNotExist
	}
	packageRooted = func(f string) (bool, error) {
		if err := fail(); err != nil {
			return false, err
		}
		return SamePathName(filepath.Dir(f), filepath.Join(root, "WindowsApps")), nil
	}
	packageSigned = func(string) (bool, error) {
		if err := fail(); err != nil {
			return false, err
		}
		return true, nil
	}
	peer := &Peer{
		Path: attr("path", program, ProofBound, "fixture"),
		Code: attr("code", Code{}, ProofBound, "fixture"),
	}
	held := func() (string, bool) {
		f, err := os.Open(program)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return ProgramAddress(FactsOfHeldFile(f, program, Code{}, ProofNone))
	}

	failures = 1
	if got, err := SubjectProgram(peer, ProofBound); err != nil || got != want {
		t.Fatalf("after one failed read the process is %q %v, want %q", got, err, want)
	}
	failures = 1
	if got, ok := held(); !ok || got != want {
		t.Fatalf("after one failed read the held file is %q %v, want %q", got, ok, want)
	}

	failures = 1 << 20
	if got, err := SubjectProgram(peer, ProofBound); !errors.Is(err, ErrPackageUnknown) || got != "" {
		t.Fatalf("an unread package named the process %q %v", got, err)
	}
	if got, ok := held(); ok {
		t.Fatalf("an unread package named the held file %q", got)
	}
	if _, _, err := InstalledPackageFamily(program); !errors.Is(err, ErrPackageUnknown) {
		t.Fatalf("an unread package answered a family: %v", err)
	}

	failures = 0
	if got, err := SubjectProgram(peer, ProofBound); err != nil || got != want {
		t.Fatalf("the next read named the process %q %v, want %q", got, err, want)
	}
}
