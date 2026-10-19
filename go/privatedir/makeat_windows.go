//go:build windows

package privatedir

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// makeAt creates and opens the folder in one NtCreateFile relative to the
// parent handle, with Make's private descriptor, and verifies the protected
// DACL on the returned handle. A folder that fails is deleted through that
// handle, which removes it only while it is empty.
func makeAt(ctx context.Context, parent fileid.Handle, name string) (fileid.Handle, error) {
	path := filepath.Join(parent.FileID().Path(), name)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fileid.Handle{}, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl(user.User.Sid.String()))
	if err != nil {
		return fileid.Handle{}, err
	}
	u, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return fileid.Handle{}, err
	}
	oa := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: windows.Handle(parent.File().Fd()), ObjectName: u,
		Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: sd}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.DELETE|windows.SYNCHRONIZE,
		&oa, &iosb, nil, windows.FILE_ATTRIBUTE_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_CREATE,
		windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		if status, ok := err.(windows.NTStatus); ok {
			err = status.Errno()
		}
		if errors.Is(err, fs.ErrExist) {
			return fileid.Handle{}, &fs.PathError{Op: "mkdir", Path: path, Err: fs.ErrExist}
		}
		return fileid.Handle{}, &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	refuse := func(why error) (fileid.Handle, error) {
		flags := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS)
		removeErr := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), uint32(unsafe.Sizeof(flags)))
		if removeErr != nil {
			removeErr = fmt.Errorf("%s is left as it is: %w", path, removeErr)
		}
		return fileid.Handle{}, errors.Join(fmt.Errorf("%w: %s: %v", ErrNotPrivate, path, why), removeErr, f.Close())
	}
	held, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return refuse(err)
	}
	if err := checkDescriptor(held, user.User.Sid); err != nil {
		return refuse(err)
	}
	made, err := fileid.FromFile(ctx, f)
	if err != nil {
		return refuse(err)
	}
	f.Close()
	return made, nil
}
