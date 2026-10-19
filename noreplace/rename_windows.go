//go:build windows

package noreplace

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// RenameNew moves from to to if the destination name is free. The source
// and destination must be on the same volume.
func RenameNew(from, to string) error {
	source, err := windowsName(from)
	if err != nil {
		return &fs.PathError{Op: "rename", Path: from, Err: err}
	}
	target, err := windowsName(to)
	if err != nil {
		return &fs.PathError{Op: "rename", Path: to, Err: err}
	}
	if err := windows.MoveFileEx(source, target, 0); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			err = fs.ErrExist
		}
		return &fs.PathError{Op: "rename", Path: to, Err: err}
	}
	return nil
}

// windowsName normalizes ordinary Win32 paths before extending them.
// An already-extended path keeps its literal spelling.
func windowsName(path string) (*uint16, error) {
	if strings.HasPrefix(path, "\\\\?\\") {
		return windows.UTF16PtrFromString(path)
	}
	if path == "" {
		return nil, windows.ERROR_INVALID_NAME
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(abs) || strings.HasPrefix(abs, "\\\\.\\") || strings.ContainsAny(abs, "?*\"<>|") {
		return nil, windows.ERROR_INVALID_NAME
	}
	if strings.HasPrefix(abs, "\\\\") {
		return windows.UTF16PtrFromString("\\\\?\\UNC\\" + abs[2:])
	}
	return windows.UTF16PtrFromString("\\\\?\\" + abs)
}
