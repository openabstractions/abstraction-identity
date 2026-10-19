package privatedir

import (
	"context"
	"errors"
	"fmt"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// CheckHeldParent reports whether the folder parent holds lets no other
// account rename or remove its entries (O7-DIR amendment, ID-D4). On Linux
// and macOS it reads only the descriptor: a folder owned by this process's
// effective user or by root, and either writable by neither group nor
// others, or sticky. On Linux the group bits carry the ACL mask; on macOS an
// extended ACL on the folder fails. A failing folder returns an error
// wrapping errors.ErrUnsupported; a zero handle returns fileid.ErrNoFile. On
// Windows it returns nil for a held folder.
func CheckHeldParent(parent fileid.Handle) error {
	if parent.File() == nil || parent.FileID().IsZero() {
		return fileid.ErrNoFile
	}
	return checkHeldParent(parent)
}

// CheckOwnNamespace reports whether only this account, SYSTEM and
// Administrators can add, remove, rename or rewrite the entries of the
// folder or file h holds (CAS-WIN-ENTRY ruling 3, ID-D4). On Windows it
// reads the owner and DACL through h, or through a handle reopened from it
// with READ_CONTROL. It admits when the owner is in that set, a DACL is
// present, and every entry other than an access-denied one names a member
// of the set, CREATOR OWNER or OWNER RIGHTS, or grants none of the
// entry-changing rights. An entry of a type it does not know refuses. A
// refusal wraps errors.ErrUnsupported and names the file and the first SID
// outside the set, or the owner. On Linux and macOS it returns nil. A zero
// handle returns fileid.ErrNoFile.
func CheckOwnNamespace(h fileid.Handle) error {
	if h.File() == nil || h.FileID().IsZero() {
		return fileid.ErrNoFile
	}
	return checkOwnNamespace(h)
}

// sharedRefusal is the shared-parent refusal both checks give: the folder or
// file is shared with another account.
func sharedRefusal(h fileid.Handle, reason string) error {
	return fmt.Errorf("%w: %s is shared with another account: %s", errors.ErrUnsupported, h.FileID().Path(), reason)
}

// MakeAt creates name, a folder private to this account, in the folder
// parent holds and returns it open (O7-DIR, ID-D4). An occupied name answers
// an error matching fs.ErrExist and is not opened or changed; an unsafe name
// answers fileid.ErrUnsafeName and a zero parent fileid.ErrNoFile; a
// cancelled ctx creates nothing. On Linux and macOS the parent must pass
// CheckHeldParent. The created folder is proved to be this call's: on
// Windows creation and opening are one call relative to parent, with Make's
// descriptor; on Linux and macOS mkdirat and openat with O_NOFOLLOW, then the
// descriptor must show this account as owner, a directory of mode 0700 with
// two links, and no ACL. A created folder that fails is removed, only when
// it is still the folder this call made, and the call answers ErrNotPrivate.
func MakeAt(ctx context.Context, parent fileid.Handle, name string) (fileid.Handle, error) {
	if parent.File() == nil || parent.FileID().IsZero() {
		return fileid.Handle{}, fileid.ErrNoFile
	}
	if err := fileid.SafeName(name); err != nil {
		return fileid.Handle{}, err
	}
	if err := ctx.Err(); err != nil {
		return fileid.Handle{}, err
	}
	if err := CheckHeldParent(parent); err != nil {
		return fileid.Handle{}, err
	}
	return makeAt(ctx, parent, name)
}
