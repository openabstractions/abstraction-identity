package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// A program that runs other publishers' code has no verified publisher for
// a title, even when the platform vendor signed it.
func TestAScriptHostHasNoTitlePublisher(t *testing.T) {
	windir := os.Getenv("WINDIR")
	explorer := filepath.Join(windir, "explorer.exe")
	if VerifiedPublisher(explorer) == "" {
		t.Skip("explorer.exe's signature is not verified on this computer")
	}
	host := filepath.Join(windir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if !ScriptHostProgram(host, Code{}) {
		t.Fatalf("%s reads as no script host", host)
	}
	if got := VerifiedPublisher(host); got != "" {
		t.Fatalf("the script host %s reads as published by %q", host, got)
	}
}
