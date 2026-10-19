package recordfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

// Open opens a record at the caller's path for reading. The caller decides
// which paths it may access. On Windows the opened file shares read, write
// and delete access, so replacement may publish a successor while the held
// file still reads the previous contents.
func Open(path string) (*os.File, error) {
	return openShared(path, windows.GENERIC_READ, windows.FILE_FLAG_BACKUP_SEMANTICS)
}

// ErrLink reports that OpenEntry found a link or another reparse point, such
// as a cloud files placeholder, at the last element of its path. The caller
// decides whether and how to follow it.
var ErrLink = errors.New("recordfile: the entry is a reparse point")

// OpenEntry opens the entry path names for reading, and for writing too when
// write is set, sharing read, write and delete access like Open. It does not
// follow a reparse point at the last element and returns ErrLink for one.
func OpenEntry(path string, write bool) (*os.File, error) {
	access := uint32(windows.GENERIC_READ)
	if write {
		access |= windows.GENERIC_WRITE
	}
	f, err := openShared(path, access, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: ErrLink}
	}
	return f, nil
}

func openShared(path string, access, flags uint32) (*os.File, error) {
	if path == "" {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	}
	nativePath := path
	if needLongPathPrefix() {
		nativePath = legacyPath(path)
	}
	name, err := windows.UTF16PtrFromString(nativePath)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	handle, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

var needLongPathPrefix = sync.OnceValue(func() bool {
	version := windows.RtlGetVersion()
	// Go opts this process into long Win32 paths starting with build 15063.
	return version.MajorVersion < 10 ||
		(version.MajorVersion == 10 && version.MinorVersion == 0 && version.BuildNumber < 15063)
})

func legacyPath(path string) string {
	windowsPath := filepath.FromSlash(path)
	if strings.HasPrefix(windowsPath, `\\?\`) || strings.HasPrefix(windowsPath, `\??\`) ||
		strings.HasPrefix(windowsPath, `\\.\`) {
		return path
	}
	length := len(path)
	if !filepath.IsAbs(path) {
		cwd, _ := syscall.Getwd()
		length += len(cwd) + 1
	}
	if length < 248 {
		return path
	}
	full, err := syscall.FullPath(path)
	if err != nil {
		return path
	}
	if server, unc := strings.CutPrefix(full, `\\`); unc {
		return `\\?\UNC\` + server
	}
	return `\\?\` + full
}
