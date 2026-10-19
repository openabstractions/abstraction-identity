//go:build windows

package noreplace

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// RenameHeldNew moves the file f holds to the name to if that name is free.
// It renames the exact object behind the handle, whatever name it has now,
// with FileRenameInfo and ReplaceIfExists false. f must be open with DELETE
// access, and to must be on f's volume. An existing name at to answers an
// error matching fs.ErrExist.
func RenameHeldNew(f *os.File, to string) error {
	name, err := windowsName(to)
	if err != nil {
		return &fs.PathError{Op: "rename", Path: to, Err: err}
	}
	// The NT spelling \??\ of the extended name reaches the file system as
	// written.
	spelled := windows.UTF16PtrToString(name)
	if rest, ok := strings.CutPrefix(spelled, `\?\`); ok {
		spelled = `\??\` + rest
	}
	wide, err := windows.UTF16FromString(spelled)
	if err != nil {
		return &fs.PathError{Op: "rename", Path: to, Err: err}
	}
	// FILE_RENAME_INFO with its name inline after the header.
	type renameInfo struct {
		replace uint32
		root    windows.Handle
		length  uint32
		name    [1]uint16
	}
	var header renameInfo
	offset := unsafe.Offsetof(header.name)
	buffer := make([]byte, int(offset)+len(wide)*2)
	info := (*renameInfo)(unsafe.Pointer(&buffer[0]))
	info.length = uint32((len(wide) - 1) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buffer[offset])), len(wide)), wide)
	err = windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileRenameInfo, &buffer[0], uint32(len(buffer)))
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		err = fs.ErrExist
	}
	if err != nil {
		return &fs.PathError{Op: "rename", Path: to, Err: err}
	}
	return nil
}
