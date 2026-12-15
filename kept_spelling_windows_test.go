//go:build windows

package identity

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// A peer started through a short (8.3) spelling of its path is named by
// the long spelling, and that spelling is read from the filesystem once for
// the life of its process, however often a service names the peer: a
// rights decision names it several times, and each expansion reads the
// folders of the path.
func TestAShortSpelledPeerIsExpandedOncePerProcess(t *testing.T) {
	// The peer is this test binary started in place through the short
	// spelling of its own path: a copy started through an alias is what
	// Windows Defender once quarantined as defense evasion.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	long := CanonicalProgramPath(filepath.Clean(self))
	p, err := windows.UTF16PtrFromString(long)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	short := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(short, long) {
		t.Skip("the filesystem gives the test binary's path no short alias")
	}

	name := pipeName(t)
	server := listen(t, name)
	cmd := exec.Command(short)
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
	peer := b.Captured()
	observed, err := peer.Path.AtLeast(ProofBound)
	if err != nil {
		t.Fatal(err)
	}
	// The platform reports the image as it was started: the alias is there
	// to expand.
	if !HasShortNameComponent(observed) {
		t.Fatalf("the peer's observed path %q keeps no short alias", observed)
	}
	want := long
	readings := 0
	stop, ok := fileid.ObserveOpens(func(path string) {
		if strings.EqualFold(path, filepath.Clean(observed)) {
			readings++
		}
	})
	if !ok {
		t.Fatal("another open observer is set")
	}
	for range 20 {
		subject, err := SubjectProgram(peer, ProofBound)
		if err != nil || subject != want {
			stop()
			t.Fatalf("subject %q %v, want %q", subject, err, want)
		}
		if facts, err := FactsOfPeer(peer, ProofBound); err != nil || facts.canonicalPath() != want {
			stop()
			t.Fatalf("facts %+v %v", facts, err)
		}
	}
	stop()
	if readings != 1 {
		t.Fatalf("the short spelling was read %d times for 40 namings of one process, want once", readings)
	}
}

// An expansion that fails leaves nothing kept: the next reading expands
// again and keeps the long spelling once it names the record's image file.
func TestAFailedExpansionIsNotKept(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "a folder with a long name")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(folder, "peer.exe")
	if err := os.WriteFile(long, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	shortFolder := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(shortFolder, folder) {
		t.Skip("the filesystem gives this folder no short alias")
	}
	short := filepath.Join(shortFolder, "peer.exe")
	key, err := fileid.FileKey(long)
	if err != nil {
		t.Fatal(err)
	}
	fileKey := func() (string, bool) { return key, true }
	failures := 1
	saved := expandProgramPath
	t.Cleanup(func() { expandProgramPath = saved })
	expandProgramPath = func(path string) string {
		if failures > 0 {
			failures--
			return path
		}
		return saved(path)
	}
	var k keptSpelling
	if got := k.of(short, fileKey); got != short {
		t.Fatalf("the failed expansion read %q, want the path as written", got)
	}
	want := CanonicalProgramPath(long)
	if got := k.of(short, fileKey); got != want {
		t.Fatalf("the second reading %q, want %q", got, want)
	}
	expandProgramPath = func(string) string {
		t.Fatal("a kept spelling was expanded again")
		return ""
	}
	if got := k.of(short, fileKey); got != want {
		t.Fatalf("the kept reading %q, want %q", got, want)
	}
}
