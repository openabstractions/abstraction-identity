package fileid

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// copyProgram copies this test binary to path.
func copyProgram(t *testing.T, path string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(path)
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

// A running program whose folder, or a parent folder, is replaced by a
// junction into another app's folder after its proof never takes on that
// app's subject: either Windows refuses to move a folder that holds a mapped
// image, or the swapped path compares by name.
func TestSameSubjectProgramRefusesAJunctionSwapWhileRunning(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "other")
	target := filepath.Join(other, "app.exe")
	copyProgram(t, target)
	for _, swap := range []struct{ name, moved string }{
		{"program folder", filepath.Join("own", "bin")},
		{"parent folder", "own"},
	} {
		t.Run(swap.name, func(t *testing.T) {
			base := filepath.Join(root, swap.name)
			program := filepath.Join(base, "own", "bin", "app.exe")
			copyProgram(t, program)
			cmd := exec.Command(program)
			cmd.Env = append(os.Environ(), holdImageVariable+"=1")
			// The child holds its image until this end of its standard input closes.
			hold, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				//unchecked: closing the child's input only ends its wait
				hold.Close()
				//unchecked: the child is this test's own and is waited on below
				cmd.Process.Kill()
				//unchecked: the child was killed; its exit status is not the test's subject
				cmd.Wait()
			}()
			moved := filepath.Join(base, swap.moved)
			if err := os.Rename(moved, moved+".gone"); err != nil {
				t.Logf("Windows refused to move %s while the image runs: %v", swap.moved, err)
				return
			}
			// The swap target mirrors the moved folder's layout.
			into := other
			if swap.moved == "own" {
				into = filepath.Join(root, "mirror")
				if err := folderLink(filepath.Join(into, "bin"), other); err != nil {
					if err := os.MkdirAll(into, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := folderLink(filepath.Join(into, "bin"), other); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := folderLink(moved, into); err != nil {
				t.Fatal(err)
			}
			t.Logf("Windows moved %s while the image runs, and a junction took its place", swap.moved)
			if SameSubjectProgram(program, target) {
				t.Fatalf("SameSubjectProgram(%q, %q) matched through a junction swap", program, target)
			}
		})
	}
}
