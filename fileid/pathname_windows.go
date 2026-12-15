package fileid

import (
	"unicode/utf16"
	"unicode/utf8"

	"github.com/openabstractions/abstraction-identity/internal/winordinal"
	"golang.org/x/sys/windows"
)

// CompareStringOrdinal with bIgnoreCase compares UTF-16 code units after
// mapping each through the system uppercase table, the table NTFS compares
// file names with. It returns CSTR_EQUAL (2) for equal strings.
// ordinalEqualIgnoringCase compares a and b as the file system compares
// names. The system table maps code unit to code unit, so names of different
// UTF-16 length are never equal. Text that is not valid UTF-8 compares byte
// for byte: two different invalid sequences must not meet as U+FFFD. When
// the system compare fails, the names compare by upcaseKey.
func ordinalEqualIgnoringCase(a, b string) bool {
	if !utf8.ValidString(a) || !utf8.ValidString(b) {
		return a == b
	}
	same, err := equalIgnoringCase(a, b)
	if err != nil {
		// The upcase table CompareStringOrdinal uses gives the same answer,
		// so a failed call never reports one name as two.
		return upcaseKey(a) == upcaseKey(b)
	}
	return same
}

// equalIgnoringCase is the system's ordinal compare. Tests replace it to
// stand for a call that fails.
var equalIgnoringCase = winordinal.EqualIgnoringCase

// RtlUpcaseUnicodeChar maps one UTF-16 code unit through the system
// uppercase table, the table CompareStringOrdinal ignores case with.
var procRtlUpcaseUnicodeChar = windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlUpcaseUnicodeChar")

// upcaseKey is PathNameKey on Windows. Text that is not valid UTF-8 keys as
// itself, as ordinalEqualIgnoringCase compares it byte for byte.
func upcaseKey(p string) string {
	if !utf8.ValidString(p) {
		return p
	}
	units := utf16.Encode([]rune(p))
	for i, u := range units {
		r, _, _ := procRtlUpcaseUnicodeChar.Call(uintptr(u))
		units[i] = uint16(r)
	}
	return string(utf16.Decode(units))
}

func init() {
	samePathName = ordinalEqualIgnoringCase
	pathNameKey = upcaseKey
}
