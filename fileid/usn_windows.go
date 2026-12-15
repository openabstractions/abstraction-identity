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

const (
	// fsctlQueryUSNJournal is FSCTL_QUERY_USN_JOURNAL: CTL_CODE(
	// FILE_DEVICE_FILE_SYSTEM, 61, METHOD_BUFFERED, FILE_ANY_ACCESS).
	fsctlQueryUSNJournal = 0x000900f4
	// fsctlReadUnprivilegedUSNJournal is FSCTL_READ_UNPRIVILEGED_USN_JOURNAL:
	// CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 234, METHOD_NEITHER, FILE_ANY_ACCESS).
	fsctlReadUnprivilegedUSNJournal = 0x000903ab
	// usnReasonClose is USN_REASON_CLOSE: the record's handle closed, and
	// every change made through it is journaled.
	usnReasonClose = 0x80000000
)

// FileChange is FileUSN with whether the file's last journal record is a
// close, read from the volume's journal through h without administrator
// rights. closed is false while a handle or mapped view that changed the
// file stays open: its later writes get no new change number until it
// closes. A journal that cannot be read answers closed false.
func FileChange(h windows.Handle) (usn uint64, closed bool, err error) {
	usn, err = FileUSN(h)
	if err != nil {
		return 0, false, err
	}
	// Both buffers are held in 64-bit words, as FileUSN's are.
	var journal [10]uint64
	var n uint32
	if err := windows.DeviceIoControl(h, fsctlQueryUSNJournal, nil, 0,
		(*byte)(unsafe.Pointer(&journal[0])), uint32(len(journal)*8), &n, nil); err != nil || n < 8 {
		return usn, false, nil
	}
	// READ_USN_JOURNAL_DATA_V1: StartUsn, ReasonMask, ReturnOnlyOnClose,
	// Timeout, BytesToWaitFor, UsnJournalID, Min and MaxMajorVersion.
	var request [6]uint64
	in := unsafe.Slice((*byte)(unsafe.Pointer(&request[0])), len(request)*8)
	binary.LittleEndian.PutUint64(in[0:], usn)
	binary.LittleEndian.PutUint32(in[8:], 0xffffffff)
	binary.LittleEndian.PutUint64(in[32:], journal[0])
	binary.LittleEndian.PutUint16(in[40:], 2)
	binary.LittleEndian.PutUint16(in[42:], 3)
	var words [128]uint64
	out := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), len(words)*8)
	if err := windows.DeviceIoControl(h, fsctlReadUnprivilegedUSNJournal, &in[0], uint32(len(in)),
		&out[0], uint32(len(out)), &n, nil); err != nil || n < 8+48 {
		return usn, false, nil
	}
	// The next USN comes first, then the record that starts at usn.
	record := out[8:n]
	var at uint64
	var reason uint32
	switch major := binary.LittleEndian.Uint16(record[4:]); {
	case major == 2 && len(record) >= 44:
		at, reason = binary.LittleEndian.Uint64(record[24:]), binary.LittleEndian.Uint32(record[40:])
	case major == 3 && len(record) >= 60:
		at, reason = binary.LittleEndian.Uint64(record[40:]), binary.LittleEndian.Uint32(record[56:])
	default:
		return usn, false, nil
	}
	return usn, at == usn && reason&usnReasonClose != 0, nil
}
