//go:build windows

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

var connections int

// connectFrom runs program once as a client and returns the peer bound for
// its connection after the process has exited.
func connectFrom(t *testing.T, program string) *Peer {
	t.Helper()
	connections++
	name := fmt.Sprintf("%s-%d", pipeName(t), connections)
	server := listen(t, name)
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), clientEnv+"="+name, clientEnv+"_PAYLOAD=x")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	at := accept(t, server)
	readFrom(t, server)
	peer := bindPeer(t, server, at)
	//unchecked: the client's exit status is not under test
	cmd.Wait()
	return peer
}

// fingerprintProgram copies the test binary to a fresh program file on a
// volume that keeps a change journal, or skips.
func fingerprintProgram(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "fingerprint.exe")
	copyFile(t, self, program)
	f, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := fileid.FileUSN(windows.Handle(f.Fd())); err != nil {
		t.Skipf("the test volume keeps no change journal: %v", err)
	}
	return program
}

func digestOf(t *testing.T, p *Peer) string {
	t.Helper()
	digest, _, ok := p.ImageDigest()
	if !ok {
		t.Fatal("no image digest")
	}
	return digest
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// A second process started from an unchanged file takes the fingerprint the
// first one's hash left, without hashing the file again.
func TestImageFingerprintIsKeptPerFileAndChangeNumber(t *testing.T) {
	program := fingerprintProgram(t)
	first := digestOf(t, connectFrom(t, program))
	hashed := imageHashes.Load()
	if second := digestOf(t, connectFrom(t, program)); second != first {
		t.Fatalf("second process digest %s, first %s", second, first)
	}
	if n := imageHashes.Load() - hashed; n != 0 {
		t.Fatalf("the unchanged file was hashed %d more times", n)
	}
	if first != fileDigest(t, program) {
		t.Fatal("the kept fingerprint is not the file's")
	}
}

// One changed byte with the same size and times gives the file a new change
// number, and the next process gets the new bytes' fingerprint.
func TestImageFingerprintFollowsChangedBytesBehindSameSizeAndTimes(t *testing.T) {
	program := fingerprintProgram(t)
	old := digestOf(t, connectFrom(t, program))
	info, err := os.Stat(program)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(program, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The last byte of the image lies past every section the loader reads.
	b := []byte{0}
	if _, err := f.ReadAt(b, info.Size()-1); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b, info.Size()-1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Chtimes(program, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.Stat(program); now.Size() != info.Size() || !now.ModTime().Equal(info.ModTime()) {
		t.Fatal("size or time moved")
	}
	got := digestOf(t, connectFrom(t, program))
	if got == old || got != fileDigest(t, program) {
		t.Fatalf("digest %s after the byte changed; old %s, file %s", got, old, fileDigest(t, program))
	}
}

// A file someone holds open for writing is hashed and its fingerprint is
// neither taken nor kept.
func TestImageFingerprintIsNotTakenWhileTheFileIsHeldForWriting(t *testing.T) {
	program := fingerprintProgram(t)
	digestOf(t, connectFrom(t, program))
	peer := connectFrom(t, program)
	writer, err := os.OpenFile(program, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	mapping, err := windows.CreateFileMapping(windows.Handle(writer.Fd()), nil, windows.PAGE_READWRITE, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(mapping)
	hashed := imageHashes.Load()
	if got := digestOf(t, peer); got != fileDigest(t, program) {
		t.Fatalf("digest %s, file %s", got, fileDigest(t, program))
	}
	if imageHashes.Load() == hashed {
		t.Fatal("a file held for writing took a kept fingerprint")
	}
}

// A running process keeps its own fingerprint after its file is replaced or
// renamed; a process of the new file gets the new file's.
func TestImageFingerprintOfARunningProcessOutlivesItsFile(t *testing.T) {
	program := fingerprintProgram(t)
	old := connectFrom(t, program)
	oldDigest := digestOf(t, old)
	if err := os.Rename(program, program+".old"); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	copyFile(t, self, program)
	f, err := os.OpenFile(program, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("a new version"))
	f.Close()
	if got := digestOf(t, old); got != oldDigest {
		t.Fatalf("the old process's fingerprint moved to %s", got)
	}
	if got := digestOf(t, connectFrom(t, program)); got != fileDigest(t, program) || got == oldDigest {
		t.Fatalf("the new file's process got %s, file %s, old %s", got, fileDigest(t, program), oldDigest)
	}
}
