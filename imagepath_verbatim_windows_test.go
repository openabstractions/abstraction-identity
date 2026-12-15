//go:build windows

package identity

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A peer running from a folder whose name ends in a dot or a space is named
// and verified as its own file, never as a signed program in the neighbouring
// folder that Win32 parsing would read for that name.
func TestPeerInTrailingFolderIsNotItsSignedNeighbour(t *testing.T) {
	signed := signedGit(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".", " "} {
		t.Run("suffix-"+strings.ReplaceAll(suffix, " ", "space"), func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"x", "x" + suffix} {
				if err := os.Mkdir(`\\?\`+filepath.Join(dir, name), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			own := `\\?\` + filepath.Join(dir, "x"+suffix, "p.exe")
			decoy := filepath.Join(dir, "x", "p.exe")
			copyExecutable(t, self, own)
			copyExecutable(t, signed, decoy)

			name := pipeName(t)
			server := listen(t, name)
			cmd := exec.Command(own)
			cmd.Env = append(os.Environ(), clientEnv+"="+name, clientEnv+"_PAYLOAD=hello", clientEnv+"_EXIT=0")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cmd.Wait() })
			at := accept(t, server)
			readFrom(t, server)

			b, err := Bind(Handle(server), &Options{ConnectedAt: at})
			if err != nil {
				t.Fatalf("Bind: %v", err)
			}
			t.Cleanup(func() { b.Close() })
			p := b.Captured()
			path, _ := p.Path.Get()
			if same, err := SameFile(path, own); err != nil || !same {
				t.Fatalf("the peer path %q does not name the peer's file: %v", path, err)
			}
			if key := ProgramKey(path); key == "" || key != ProgramKey(own) {
				t.Fatalf("the peer path %q keys as %q, the peer's file as %q", path, key, ProgramKey(own))
			}
			if code, proof := p.Code.Get(); code.Trusted || proof != ProofUnsigned {
				t.Fatalf("the unsigned peer reads %+v at %v, want its own unsigned verdict", code, proof)
			}
		})
	}
}

func copyExecutable(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
