//go:build linux

package identity

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// A running process keeps the path of its first capture after its file is
// renamed, and its image digest and device and inode are the file it runs.
func TestRunningProcessKeepsFirstCaptureAfterFileRenamed(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "client")
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(program, os.O_CREATE|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	held, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	want, err := fileid.FileKeyOf(held)
	held.Close()
	if err != nil {
		t.Fatal(err)
	}

	l, path := listenUnix(t)
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), unixClientEnv+"="+path, unixPayloadEnv+"=x", unixLingerEnv+"="+lingerUntilClose)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	c, at, _ := acceptAndRead(t, l)
	before := identify(t, c, at)
	first, proof := before.Path.Get()
	if first != program || proof < ProofBound {
		t.Skipf("this kernel does not pin peers by pidfd: %q %v", first, proof)
	}
	if err := os.Rename(program, program+".old"); err != nil {
		t.Fatal(err)
	}
	after := identify(t, c, at)
	if got, _ := after.Path.Get(); got != program {
		t.Fatalf("path after rename %q, want %q", got, program)
	}
	if _, _, ok := after.ImageDigest(); !ok {
		t.Fatal("no image digest")
	}
	if got, ok := after.ImageFileKey(); !ok || got != want {
		t.Fatalf("image file key %q %v, want %q", got, ok, want)
	}
}
