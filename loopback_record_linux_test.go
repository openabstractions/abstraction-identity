//go:build linux

package identity

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// copyOfThisTest copies the test binary to a new folder and is the copy's
// path and the SHA-256 of its bytes.
func copyOfThisTest(t *testing.T) (string, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "client")
	if err := os.WriteFile(program, data, 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return program, hex.EncodeToString(sum[:])
}

// bindDialingProgram starts program as a loopback dialer and binds the
// accepted connection as the gateway window binds its callers.
func bindDialingProgram(t *testing.T, program string) *Binding {
	t.Helper()
	l := listenLoopback(t)
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), loopbackDialEnv+"="+l.Addr().String())
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	conn, err := l.Accept()
	at := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatalf("the dialer did not report: %v", err)
	}
	b, err := BindLoopback(conn, &Options{ConnectedAt: at, SkipCodeSignature: true})
	if err != nil {
		t.Fatalf("binding the dialer: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

// refuseRecords makes every process-instance record that is not yet made
// fail, as a system call that fails does, until cleanup.
func refuseRecords(t *testing.T) {
	t.Helper()
	instances.Lock()
	saved := instances.failed
	instances.failed = true
	instances.Unlock()
	t.Cleanup(func() {
		instances.Lock()
		instances.failed = saved
		instances.Unlock()
	})
}

// A loopback caller carries the process-instance record of the image it
// runs: its digest is the running file's, read through the process, after
// another file was put at its path; the binding still names that process.
func TestLinuxLoopbackCallerCarriesTheImageItRuns(t *testing.T) {
	program, want := copyOfThisTest(t)
	b := bindDialingProgram(t, program)
	p := b.Captured()
	if got, _ := p.Path.Get(); got != program {
		t.Fatalf("bound path %q, want %q", got, program)
	}
	staged := program + ".new"
	if err := os.WriteFile(staged, []byte("another program"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, program); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Peer(); err != nil {
		t.Fatalf("the running process after its path changed file: %v", err)
	}
	if p.ImageUnavailable() {
		t.Fatal("the loopback caller's image reads as unavailable")
	}
	digest, size, ok := p.ImageDigest()
	if !ok || digest != want {
		t.Fatalf("image digest %q %d %v, want the running file's %q", digest, size, ok, want)
	}
}

// A loopback caller whose process record could not be made has its image
// unread: no digest, and ImageUnavailable.
func TestLinuxLoopbackCallerWithoutARecordIsImageUnread(t *testing.T) {
	program, _ := copyOfThisTest(t)
	refuseRecords(t)
	p := bindDialingProgram(t, program).Captured()
	if _, _, ok := p.ImageDigest(); ok {
		t.Fatal("a caller with no record carries an image digest")
	}
	if !p.ImageUnavailable() {
		t.Fatal("a caller whose record could not be made does not read as image unavailable")
	}
}

// A Unix socket peer whose process record could not be made has its image
// unread.
func TestLinuxUnixPeerWithoutARecordIsImageUnread(t *testing.T) {
	program, _ := copyOfThisTest(t)
	refuseRecords(t)
	l, path := listenUnix(t)
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), unixClientEnv+"="+path, unixPayloadEnv+"=x", unixLingerEnv+"="+lingerUntilClose)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	c, at, _ := acceptAndRead(t, l)
	p := identify(t, c, at)
	if got, proof := p.Path.Get(); got != program || proof < ProofBound {
		t.Skipf("this kernel does not pin peers by pidfd: %q %v", got, proof)
	}
	if !p.ImageUnavailable() {
		t.Fatal("a peer whose record could not be made does not read as image unavailable")
	}
}
