//go:build windows

package privatedir

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// checkHeldParent is nil for a held folder: MakeAt's Windows continuity
// needs no parent condition (O7-POSIX-SURFACE ruling 2).
func checkHeldParent(parent fileid.Handle) error {
	if !parent.FileID().IsDir() {
		return sharedRefusal(parent, "it is not a folder")
	}
	return nil
}

const (
	fileAddFile         = 0x2  // FILE_ADD_FILE, FILE_WRITE_DATA on a file
	fileAddSubdirectory = 0x4  // FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA on a file
	fileDeleteChild     = 0x40 // FILE_DELETE_CHILD
)

// entryChanging are the rights that add, remove, rename or rewrite a
// folder's entries or a file's own entry (CAS-WIN-ENTRY ruling 3).
const entryChanging = fileAddFile | fileAddSubdirectory | fileDeleteChild |
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED

func checkOwnNamespace(h fileid.Handle) error {
	sd, err := heldSecurity(h)
	if err != nil {
		return sharedRefusal(h, "its owner and DACL cannot be read: "+err.Error())
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	trusted, err := trustedSet(user.User.Sid)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !trusted.has(owner) {
		return sharedRefusal(h, fmt.Sprintf("it is owned by %v", owner))
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return sharedRefusal(h, "it has no DACL, which admits everyone")
	}
	creatorOwner, err := windows.CreateWellKnownSid(windows.WinCreatorOwnerSid)
	if err != nil {
		return err
	}
	ownerRights, err := windows.StringToSid("S-1-3-4")
	if err != nil {
		return err
	}
	return walkDACL(dacl, func(kind byte, mask windows.ACCESS_MASK, sid *windows.SID) error {
		switch {
		case kind == windows.ACCESS_DENIED_ACE_TYPE:
			return nil
		case kind != windows.ACCESS_ALLOWED_ACE_TYPE:
			return sharedRefusal(h, fmt.Sprintf("its DACL holds an entry of type %d", kind))
		case trusted.has(sid) || sid.Equals(creatorOwner) || sid.Equals(ownerRights) || mask&entryChanging == 0:
			return nil
		}
		return sharedRefusal(h, fmt.Sprintf("its DACL lets %v change its entries", sid))
	})
}

// heldSecurity reads the owner and DACL through h, or through a handle
// reopened from h's own file object with READ_CONTROL when h lacks it.
func heldSecurity(h fileid.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
	const want = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	sd, err := windows.GetSecurityInfo(windows.Handle(h.File().Fd()), windows.SE_FILE_OBJECT, want)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return sd, err
	}
	options := uint32(windows.FILE_NON_DIRECTORY_FILE)
	if h.FileID().IsDir() {
		options = windows.FILE_DIRECTORY_FILE
	}
	name, err := windows.NewNTUnicodeString("")
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: windows.Handle(h.File().Fd()), ObjectName: name}
	var reopened windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&reopened, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_FOR_BACKUP_INTENT, 0, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(reopened)
	return windows.GetSecurityInfo(reopened, windows.SE_FILE_OBJECT, want)
}

// trusted is the set T of CAS-WIN-ENTRY ruling 2 and the models rule: this
// account, LocalSystem and BUILTIN\Administrators.
type trusted []*windows.SID

func trustedSet(user *windows.SID) (trusted, error) {
	t := trusted{user}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return nil, err
		}
		t = append(t, sid)
	}
	return t, nil
}

func (t trusted) has(sid *windows.SID) bool {
	for _, a := range t {
		if sid.Equals(a) {
			return true
		}
	}
	return false
}

// walkDACL visits every entry of dacl with its type, mask and SID: the one
// ACE walk checkModelsDescriptor and CheckOwnNamespace share.
func walkDACL(dacl *windows.ACL, visit func(kind byte, mask windows.ACCESS_MASK, sid *windows.SID) error) error {
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if err := visit(ace.Header.AceType, ace.Mask, (*windows.SID)(unsafe.Pointer(&ace.SidStart))); err != nil {
			return err
		}
	}
	return nil
}
