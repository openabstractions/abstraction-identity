//go:build windows

package privatedir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sddl is a private folder's descriptor: owned by the account, with a
// protected DACL of two entries its files and folders inherit, the account
// and SYSTEM with full control.
func sddl(sid string) string {
	return fmt.Sprintf("O:%sD:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)", sid, sid)
}

// What MakeAdmitting gives an AppContainer: on the folder itself read,
// write and execute (FILE_GENERIC_READ, FILE_GENERIC_WRITE and
// FILE_GENERIC_EXECUTE), so it adds files and folders but cannot delete or
// rename the folder; on what the folder holds the same and DELETE.
const (
	containerFolder = "0x1201bf"
	containerHeld   = "0x1301bf"
)

// Make creates dir with the private descriptor applied at creation, so
// there is no moment when it carries the parent's inherited entries.
// CreateDirectory refuses an existing path, a link included (fs.ErrExist).
func Make(dir string) error { return makeWith(dir, "") }

// MakeAdmitting is Make with entries for container, one AppContainer's SID
// (S-1-15-2 and seven sub-authorities): it may read and write in the folder
// and read, write and delete what it holds. A provider makes an engine's
// launch folder this way when the engine runs in that container and binds
// its socket in the folder (provider kit KIT-P7); the folder is the
// launch's own and is removed with it. Any other SID is refused, the groups
// of every AppContainer (S-1-15-2-1, S-1-15-2-2) included.
func MakeAdmitting(dir, container string) error {
	sid, err := windows.StringToSid(container)
	if err != nil {
		return fmt.Errorf("privatedir: %q is not an AppContainer SID", container)
	}
	// Judged on the canonical text, as identity's listen judges a pipe's
	// container.
	parts := strings.Split(sid.String(), "-")
	if len(parts) != 11 || parts[2] != "15" || parts[3] != "2" {
		return fmt.Errorf("privatedir: %s is not one AppContainer's SID", sid)
	}
	return makeWith(dir, fmt.Sprintf("(A;;%s;;;%s)(A;OICIIO;%s;;;%s)", containerFolder, sid, containerHeld, sid))
}

func makeWith(dir, extra string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl(user.User.Sid.String()) + extra)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(name, &sa); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("%s: %w", dir, fs.ErrExist)
		}
		return err
	}
	return nil
}

// Tighten gives dir, an existing folder, the private descriptor: this
// account becomes its owner and its DACL is replaced by the protected one
// Make sets. It opens dir as itself and refuses a link, a junction or a
// file on that handle, then writes the descriptor through the same handle
// with SetKernelObjectSecurity, which propagates nothing: what the folder
// already holds keeps its own descriptor, a model folder's (ID-D3) and a
// second name of one of its files included. SetNamedSecurityInfo would
// re-propagate inheritance through every name below the folder. Tighten
// judges nothing else; a caller tightens only a folder no other account
// could have written into (storage STO-L9), and CheckDir judges the result.
func Tighten(dir string) error {
	e, _, err := openEntry(dir)
	if err != nil {
		return err
	}
	//unchecked: the handle carries no data written; a failed close changes nothing
	defer e.close()
	if !e.dir {
		return fmt.Errorf("%s is not a directory", dir)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl(user.User.Sid.String()))
	if err != nil {
		return err
	}
	return windows.SetKernelObjectSecurity(e.h,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd)
}

// check refuses dir unless it is a directory with no reparse point, owned
// by this account, with a protected DACL that allows only this account and
// SYSTEM.
func check(dir string) error {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	return checkDirectory(attributes, func() (*windows.SECURITY_DESCRIPTOR, error) {
		return windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	})
}

func checkHeldDir(dir *os.File) error {
	raw, err := dir.SyscallConn()
	if err != nil {
		return err
	}
	var checkErr error
	if err := raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		var info windows.ByHandleFileInformation
		if checkErr = windows.GetFileInformationByHandle(h, &info); checkErr != nil {
			return
		}
		checkErr = checkDirectory(info.FileAttributes, func() (*windows.SECURITY_DESCRIPTOR, error) {
			return windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		})
	}); err != nil {
		return err
	}
	return checkErr
}

func checkDirectory(attributes uint32, descriptor func() (*windows.SECURITY_DESCRIPTOR, error)) error {
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("it is not a directory")
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("it is a link or junction")
	}
	sd, err := descriptor()
	if err != nil {
		return err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	return checkDescriptor(sd, user.User.Sid)
}

// checkDescriptor is check's rule on a security descriptor: the owner is
// user, the DACL is protected from inheritance, and every entry allows user
// or SYSTEM.
func checkDescriptor(sd *windows.SECURITY_DESCRIPTOR, user *windows.SID) error {
	return checkOwnerDescriptor(sd, user, true)
}

const privateFileRead = true

func checkFileHandle(file *os.File, _ fs.FileInfo) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	return checkOwnerDescriptor(sd, user.User.Sid, false)
}

// Files created by CAS inherit the private parent DACL. Check its actual ACEs;
// directories retain the existing protected-DACL requirement unchanged.
func checkOwnerDescriptor(sd *windows.SECURITY_DESCRIPTOR, user *windows.SID, requireProtected bool) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !owner.Equals(user) {
		return fmt.Errorf("it is owned by %v, not this account", owner)
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if requireProtected && control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("its DACL inherits entries from its parent")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("it has no DACL, which admits everyone")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			// A deny entry narrows access; any other type is refused.
			if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
				continue
			}
			return fmt.Errorf("its DACL holds an entry of type %d", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(user) && !sid.Equals(system) {
			return fmt.Errorf("its DACL admits %v", sid)
		}
	}
	return nil
}
