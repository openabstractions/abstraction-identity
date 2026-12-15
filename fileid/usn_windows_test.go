package fileid

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestFileUSNIsReadIntoAnAlignedRecord reads a file's change number
// through FileUSN, and shows the cause it guards against: the file system
// refuses a request or record buffer off a 4-byte boundary with
// ERROR_INVALID_USER_BUFFER, as storage, the facade and serve each met
// when an array of theirs happened to sit there; which builds that hit
// varies with the frame's layout, a race build among them.
func TestFileUSNIsReadIntoAnAlignedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := windows.Handle(f.Fd())
	var journal [10]uint64
	var n uint32
	if windows.DeviceIoControl(h, 0x000900f4, nil, 0, (*byte)(unsafe.Pointer(&journal[0])), uint32(unsafe.Sizeof(journal)), &n, nil) != nil {
		t.Skip("the test folder's volume keeps no change journal")
	}
	first, err := FileUSN(h)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 64 {
		if usn, err := FileUSN(h); err != nil || usn != first {
			t.Fatalf("read %d answered %d, %v; want %d", i, usn, err, first)
		}
	}

	var words [129]uint64
	off := (*byte)(unsafe.Add(unsafe.Pointer(&words[0]), 2))
	err = windows.DeviceIoControl(h, fsctlReadFileUSNData, nil, 0, off, 1024, &n, nil)
	if !errors.Is(err, windows.ERROR_INVALID_USER_BUFFER) {
		t.Fatalf("a record buffer 2 bytes off a 4-byte boundary answered %v, want ERROR_INVALID_USER_BUFFER", err)
	}
	versions := [3]uint16{0, 2, 3}
	err = windows.DeviceIoControl(h, fsctlReadFileUSNData, (*byte)(unsafe.Pointer(&versions[1])), 4, (*byte)(unsafe.Pointer(&words[0])), 1024, &n, nil)
	if uintptr(unsafe.Pointer(&versions[1]))%4 != 0 && !errors.Is(err, windows.ERROR_INVALID_USER_BUFFER) {
		t.Fatalf("a request 2 bytes off a 4-byte boundary answered %v, want ERROR_INVALID_USER_BUFFER", err)
	}

	if err := os.WriteFile(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if after, err := FileUSN(h); err != nil || after == first {
		t.Fatalf("after a write the change number is %d, %v; it was %d", after, err, first)
	}
}
