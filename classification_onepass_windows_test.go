//go:build windows

package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// A first reading of an image reads its bytes once: the classification's
// scan gives the digest a later hold of the same content answers from, and
// a marker across a piece border is found.
func TestAFirstReadingReadsTheImageOnce(t *testing.T) {
	data := make([]byte, 9<<20+123)
	rand.Read(data)
	// Electron's fuse wire with RunAsNode on, across the scan's first piece border.
	at := 4<<20 - 7
	copy(data[at:], electronSentinel)
	wire := at + len(electronSentinel)
	data[wire], data[wire+1], data[wire+2] = 1, 1, '1'
	path := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	held := HoldContent(f)
	defer held.Close()
	if held.stamp == "" {
		t.Skip("the test folder's volume keeps no change journal: no hold keeps a digest")
	}

	reads, read := scanReads.Load(), scanBytes.Load()
	if err := ReadClassification(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	size := int64(len(data))
	// The headers the scan reads besides the pass are a few blocks.
	if got := scanBytes.Load() - read; got < size || got > size+4*imageBlock {
		t.Fatalf("the scan read %d bytes of a %d-byte image in %d reads; want one pass", got, size, scanReads.Load()-reads)
	}
	digest, n, ok := held.Digest(func() (string, int64, bool) {
		t.Error("the digest read the image again")
		return "", 0, false
	})
	want := sha256.Sum256(data)
	if !ok || n != size || digest != hex.EncodeToString(want[:]) {
		t.Fatalf("digest %q %d %v, want the scanned bytes' %x", digest, n, ok, want)
	}
	if c := ClassifyProgram(path, Code{}); c.ForeignCode != ForeignCodeElectronRunAsNode {
		t.Fatalf("classification %+v, want %s", c, ForeignCodeElectronRunAsNode)
	}
	if err := KeptClassification(path); err != nil {
		t.Fatal(err)
	}
	if got := scanBytes.Load() - read; got > size+4*imageBlock {
		t.Fatalf("the checks after the reading read the image again: %d bytes", got)
	}
}
