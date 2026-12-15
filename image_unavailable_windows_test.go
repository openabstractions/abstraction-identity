//go:build windows

package identity

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A process record whose image file cannot be opened by its ID reports
// ImageUnavailable; a record whose digest was read and a peer with no
// record do not.
func TestAnImageRecordUnreadableNowIsUnavailable(t *testing.T) {
	program := filepath.Join(t.TempDir(), "client.exe")
	if err := os.WriteFile(program, []byte("an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	record := func() *instance {
		pathW, _ := windows.UTF16PtrFromString(program)
		h, err := windows.CreateFile(pathW, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		file, ok := fileIdentity(h)
		if !ok {
			t.Fatal("no file identity")
		}
		volumeW := make([]uint16, windows.MAX_LONG_PATH)
		if err := windows.GetVolumePathName(pathW, &volumeW[0], uint32(len(volumeW))); err != nil {
			t.Fatal(err)
		}
		return &instance{path: program, volume: windows.UTF16ToString(volumeW), file: file}
	}
	readable := &Peer{image: record()}
	if _, _, ok := readable.ImageDigest(); !ok || readable.ImageUnavailable() {
		t.Fatal("a record whose file was read reports ImageUnavailable")
	}
	if (&Peer{}).ImageUnavailable() || (*Peer)(nil).ImageUnavailable() {
		t.Fatal("a peer with no image record reports ImageUnavailable")
	}
	gone := &Peer{image: record()}
	if err := os.Remove(program); err != nil {
		t.Fatal(err)
	}
	if !gone.ImageUnavailable() {
		t.Fatal("a record whose file cannot be opened by ID does not report ImageUnavailable")
	}
}
