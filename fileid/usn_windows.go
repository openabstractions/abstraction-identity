package fileid

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fsctlReadFileUSNData is FSCTL_READ_FILE_USN_DATA: CTL_CODE(
// FILE_DEVICE_FILE_SYSTEM, 58, METHOD_NEITHER, FILE_ANY_ACCESS).
const fsctlReadFileUSNData = 0x000900eb

// FileUSN answers the update sequence number the volume's change journal
// holds for the open file h. NTFS and ReFS give a file a new USN on every
// data or attribute change, including a write that puts the file's times
// back, and no caller can set it. Reading it needs no administrator rights.
// A volume without a change journal answers an error, as does a file whose
// USN is 0. The error carries the Windows error code.
func FileUSN(h windows.Handle) (uint64, error) {
	// The control is METHOD_NEITHER: the file system reads the request and
	// writes the record in place, and refuses either buffer off a 4-byte
	// boundary (ERROR_INVALID_USER_BUFFER, 1784). Arrays of bytes or 16-bit
	// words may sit at any such address, so both are held in 32- and 64-bit
	// words.
	//
	// READ_FILE_USN_DATA's two 16-bit fields ask for a version 2 or 3
	// record; ReFS's 128-bit file references need version 3.
	versions := uint32(2 | 3<<16)
	var words [128]uint64
	record := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), len(words)*8)
	var n uint32
	if err := windows.DeviceIoControl(h, fsctlReadFileUSNData, (*byte)(unsafe.Pointer(&versions)), uint32(unsafe.Sizeof(versions)),
		&record[0], uint32(len(record)), &n, nil); err != nil {
		var code windows.Errno
		errors.As(err, &code)
		return 0, fmt.Errorf("fileid: the file's change number (code %d): %w", uint32(code), err)
	}
	if n < 8 {
		return 0, fmt.Errorf("fileid: the file's change record holds %d bytes", n)
	}
	// USN_RECORD_V2 keeps the USN at byte 24 (64-bit file references);
	// USN_RECORD_V3 at byte 40 (128-bit ones).
	var usn uint64
	switch major := binary.LittleEndian.Uint16(record[4:]); {
	case major == 2 && n >= 32:
		usn = binary.LittleEndian.Uint64(record[24:])
	case major == 3 && n >= 48:
		usn = binary.LittleEndian.Uint64(record[40:])
	default:
		return 0, fmt.Errorf("fileid: the file's change record is version %d of %d bytes", major, n)
	}
	if usn == 0 {
		return 0, errors.New("fileid: the file has no change number; its volume keeps no change journal")
	}
	return usn, nil
}
