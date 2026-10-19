package fileid

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// FromFile describes a duplicate of an already-open native descriptor. The
// caller retains f; the returned Handle owns its duplicate. It reads canonical
// identity and final-path facts, refuses a name-surrogate object, and performs
// no ancestor walk or authority check. Its access/sharing stay those of f.
func FromFile(ctx context.Context, f *os.File) (Handle, error) {
	if f == nil {
		return Handle{}, ErrNoFile
	}
	if err := ctx.Err(); err != nil {
		return Handle{}, err
	}
	var duplicate windows.Handle
	self := windows.CurrentProcess()
	if err := windows.DuplicateHandle(self, windows.Handle(f.Fd()), self, &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return Handle{}, err
	}
	tag, err := readAttributeTag(duplicate)
	if err != nil || isLink(tag) {
		if err == nil {
			err = ErrLink
		}
		return Handle{}, errors.Join(err, windows.CloseHandle(duplicate))
	}
	h, err := describe(duplicate, f.Name())
	if err != nil {
		return Handle{}, err
	}
	if err := ctx.Err(); err != nil {
		return Handle{}, errors.Join(err, h.Close())
	}
	return h, nil
}

var openMetadataAt = ntCreate

// ReopenMetadata opens the same object f holds for attributes and security
// metadata. The Windows reopen keeps data access, write and delete out of the
// handle and uses a no-recall open. The caller closes the returned file; f
// remains open and retains its access.
func ReopenMetadata(f *os.File) (*os.File, error) {
	if f == nil {
		return nil, ErrNoFile
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var key string
	var opened windows.Handle
	var reopenErr error
	if err := raw.Control(func(fd uintptr) {
		held := windows.Handle(fd)
		key, reopenErr = fileKeyHandle(held)
		if reopenErr != nil {
			return
		}
		tag, err := readAttributeTag(held)
		if err != nil {
			reopenErr = err
			return
		}
		options := uint32(windows.FILE_NON_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT)
		if tag.attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			options = windows.FILE_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT
		}
		// An empty native name selects the held object itself.
		opened, reopenErr = openMetadataAt(held, "", accessIdentity|windows.READ_CONTROL, windows.FILE_OPEN, options)
	}); err != nil {
		return nil, err
	}
	if reopenErr != nil {
		return nil, reopenErr
	}
	current, err := fileKeyHandle(opened)
	if err == nil && current != key {
		err = errors.New("fileid: metadata handle differs from the held object")
	}
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(opened))
	}
	return os.NewFile(uintptr(opened), f.Name()), nil
}
