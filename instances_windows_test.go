//go:build windows

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A running process keeps the path and signature verdict of its first
// capture after its file is renamed and another file is put at its path.
func TestRunningProcessKeepsFirstCaptureAfterFileReplaced(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "client.exe")
	copyFile(t, self, program)

	first, second := pipeName(t)+"-1", pipeName(t)+"-2"
	server := listen(t, first)
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), clientEnv+"="+first, clientEnv+"_PAYLOAD=x", clientEnv+"_SECOND="+second)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Wait() })
	at := accept(t, server)
	readFrom(t, server)
	before := bindPeer(t, server, at)

	if err := os.Rename(program, program+".old"); err != nil {
		t.Fatal(err)
	}
	copyFile(t, self, program)
	f, err := os.OpenFile(program, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("another image"))
	f.Close()

	server2 := listen(t, second)
	at2 := accept(t, server2)
	readFrom(t, server2)
	after := bindPeer(t, server2, at2)

	beforePath, _ := before.Path.Get()
	afterPath, _ := after.Path.Get()
	if !strings.EqualFold(beforePath, program) || afterPath != beforePath {
		t.Fatalf("path %q, then %q; want %q both times", beforePath, afterPath, program)
	}
	original, _ := os.ReadFile(program + ".old")
	want := sha256.Sum256(original)
	if digest, size, ok := after.ImageDigest(); !ok || digest != hex.EncodeToString(want[:]) || size != int64(len(original)) {
		t.Fatalf("image digest %s %d %v, want the first image's", digest, size, ok)
	}
	beforeCode, beforeProof := before.Code.Get()
	afterCode, afterProof := after.Code.Get()
	if !reflect.DeepEqual(beforeCode, afterCode) || beforeProof != afterProof {
		t.Fatalf("code %+v %v, then %+v %v", beforeCode, beforeProof, afterCode, afterProof)
	}
}

func bindPeer(t *testing.T, server windows.Handle, at time.Time) *Peer {
	t.Helper()
	b, err := Bind(Handle(server), &Options{ConnectedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	p, err := b.Peer()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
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

// Past the record's bound a connection is kept nowhere, and its image digest
// is still read from the file the process runs, by file identity, after
// another file is put at its path.
func TestUnkeptCaptureReadsTheRunningImage(t *testing.T) {
	limit := instanceLimit
	instanceLimit = 0
	t.Cleanup(func() { instanceLimit = limit })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "client.exe")
	copyFile(t, self, program)

	// Earlier tests' instances may still be recorded; this connection adds
	// none.
	before := recordedInstances()
	name := pipeName(t)
	server := listen(t, name)
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), clientEnv+"="+name, clientEnv+"_PAYLOAD=x")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Wait() })
	at := accept(t, server)
	readFrom(t, server)
	peer := bindPeer(t, server, at)
	if n := recordedInstances(); n != before {
		t.Fatalf("the record holds %d instances past its bound, had %d", n, before)
	}

	if err := os.Rename(program, program+".old"); err != nil {
		t.Fatal(err)
	}
	copyFile(t, self, program)
	f, err := os.OpenFile(program, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("another image"))
	f.Close()

	original, _ := os.ReadFile(program + ".old")
	want := sha256.Sum256(original)
	if digest, size, ok := peer.ImageDigest(); !ok || digest != hex.EncodeToString(want[:]) || size != int64(len(original)) {
		t.Fatalf("image digest %s %d %v, want the running image's", digest, size, ok)
	}
}
