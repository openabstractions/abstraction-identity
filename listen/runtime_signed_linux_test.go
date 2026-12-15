//go:build linux

package listen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// A Linux runtime without a signature file beside it connects, as published
// Linux runtimes carry none.
func TestInstalledLookupConnectsUnsignedLinuxRuntime(t *testing.T) {
	if err := runtimeExchange(t, true); err != nil {
		t.Fatalf("an unsigned Linux runtime was refused: %v", err)
	}
}

// A signature file beside the runtime that does not verify refuses it and
// names the program.
func TestInstalledLookupRefusesBadLinuxSignature(t *testing.T) {
	program := filepath.Join(t.TempDir(), "openabstractions")
	if err := os.WriteFile(program, []byte("\x7fELF runtime"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runtimeImageVerdict(program, runtimePeer{}); err != nil {
		t.Fatalf("a runtime without a signature file was refused: %v", err)
	}
	if err := os.WriteFile(program+identity.DetachedSignatureSuffix, []byte("not a signature"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runtimeImageVerdict(program, runtimePeer{})
	if err == nil || !strings.Contains(err.Error(), program) {
		t.Fatalf("a bad signature file connected: %v", err)
	}
}
