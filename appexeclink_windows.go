//go:build windows

package identity

import (
	"encoding/binary"
	"path/filepath"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// ioReparseTagAppExecLink is IO_REPARSE_TAG_APPEXECLINK (winnt.h): an app
// execution alias, the file under %LOCALAPPDATA%\Microsoft\WindowsApps that
// starts a packaged program, Python from the Microsoft Store's python.exe
// among them.
const ioReparseTagAppExecLink = 0x8000001B

// appExecLinkTarget is the program file an app execution alias at path
// starts, read from the alias's reparse data without following it: the
// third of its NUL-terminated strings after the version, after the package
// family and the application user model id. ok is false for any other file.
// The target is a name the alias's writer chose; PackagedProgram accepts it
// only inside an installed package's folder.
func appExecLinkTarget(path string) (string, bool) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0, &buf[0], uint32(len(buf)), &n, nil) != nil || n < 12 {
		return "", false
	}
	buf = buf[:n]
	if binary.LittleEndian.Uint32(buf[0:4]) != ioReparseTagAppExecLink {
		return "", false
	}
	size := int(binary.LittleEndian.Uint16(buf[4:6]))
	if 8+size > len(buf) || size < 4 {
		return "", false
	}
	data := buf[12 : 8+size] // after the tag, the lengths and the version
	var units []uint16
	for i := 0; i+1 < len(data); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(data[i:i+2]))
	}
	var fields []string
	start := 0
	for i, u := range units {
		if u == 0 {
			fields = append(fields, string(utf16.Decode(units[start:i])))
			start = i + 1
		}
	}
	if len(fields) < 3 || !filepath.IsAbs(fields[2]) {
		return "", false
	}
	return filepath.Clean(fields[2]), true
}
