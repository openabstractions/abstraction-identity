package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func developerMachineFixture(t *testing.T, folder, name string) windows.Handle {
	t.Helper()
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, name)
	if err := os.WriteFile(path, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return windows.Handle(file.Fd())
}

// The developer-machine rule admits the Panel, a helper and residencyd only
// inside OA's install folder, with Developer Mode on and an administrator-owned
// folder. Another administrator-owned folder gets nothing, and an admitted
// image names no publisher.
func TestDeveloperMachineAdmitsOnlyOAsInstallFolder(t *testing.T) {
	mode, owned := developerMode, machineOwnedFile
	t.Cleanup(func() { developerMode, machineOwnedFile = mode, owned; SetInstallFolderSource(nil) })
	root := t.TempDir()
	install := filepath.Join(root, "Program Files", "OpenAbstractions")
	SetInstallFolderSource(func() string { return install })
	for _, name := range []string{"Abstraction Panel.exe", "oa-opencode-integration.exe", "residencyd.exe"} {
		inside := developerMachineFixture(t, filepath.Join(install, "tools"), name)
		elsewhere := developerMachineFixture(t, filepath.Join(root, "Program Files", "OpenAbstractionsForged"), name)
		developerMode = func() bool { return true }
		machineOwnedFile = func(string) error { return nil }
		if err := DeveloperMachine(inside); err != nil {
			t.Fatalf("%s: install folder: %v", name, err)
		}
		if err := DeveloperMachine(elsewhere); err == nil || !strings.Contains(err.Error(), "install folder") {
			t.Fatalf("%s: another administrator-owned folder: %v", name, err)
		}
		machineOwnedFile = func(string) error { return errors.New("user-writable") }
		if err := DeveloperMachine(inside); err == nil || !strings.Contains(err.Error(), "administrator-owned") {
			t.Fatalf("%s: user-writable: %v", name, err)
		}
		developerMode = func() bool { return false }
		machineOwnedFile = func(string) error { return nil }
		if err := DeveloperMachine(inside); !errors.Is(err, ErrDeveloperModeOff) {
			t.Fatalf("%s: Developer Mode off: %v", name, err)
		}
	}
	code := Code{Status: StatusDeveloperMachine, DevMachine: true, CommonName: "openabstractions-release (OpenAbstractions development)"}
	if _, ok := PublisherOfCode(code, ProofUnsigned); ok {
		t.Fatal("a developer-machine image names a publisher")
	}
}
