//go:build windows

package identity

import (
	"errors"
	"fmt"
	"io"

	"golang.org/x/sys/windows"
)

// verifyHeld runs the Authenticode policy over the held file, names its
// signer, and adds the version resource of a trusted file. The resource is
// read from the held handle before and after the verification, and the two
// reads must agree, so the strings come from the bytes Windows verified: a
// change in between is an error. The peer and exported path callers also
// enforce their own same-path binding after this held-file operation.
// Neither a running image (its mapped section) nor a file VerifyFile holds
// (verifyFileShare) can be opened for writing during the span; the second
// read is the check that does not rest on either. A trusted file whose
// resource could not be read (an I/O failure, errUnreadable) is abandoned
// too: no resource and an unread one are different answers. A file with no
// resource, or one that does not parse, names nothing. GetFileVersionInfo is
// not used: it reads by path, and for a file with a language resource file
// it returns the .mui's resource (powershell.exe's reads OriginalFilename
// PowerShell.EXE.MUI).
func verifyHeld(file windows.Handle, pathW *uint16, revocation bool) (Code, Proof, error) {
	return verifyHeldCaptured(file, pathW, revocation, nil)
}

func verifyHeldCaptured(file windows.Handle, pathW *uint16, revocation bool, publisherKey *string) (Code, Proof, error) {
	before, beforeErr := heldVersion(file)
	code, verdict := verifyTrustCaptured(file, pathW, revocation, publisherKey)
	if !code.Trusted {
		return code, verdict, nil
	}
	after, afterErr := heldVersion(file)
	if errors.Is(beforeErr, errUnreadable) || errors.Is(afterErr, errUnreadable) {
		if publisherKey != nil {
			*publisherKey = ""
		}
		return Code{}, ProofNone, fmt.Errorf("the file's version resource could not be read: %w", errors.Join(beforeErr, afterErr))
	}
	if after != before || (beforeErr == nil) != (afterErr == nil) {
		if publisherKey != nil {
			*publisherKey = ""
		}
		return Code{}, ProofNone, errors.New("the file's version resource changed during verification")
	}
	code.Description, code.OriginalName, code.Product = after.description, after.originalName, after.product
	return code, verdict, nil
}

// heldVersion reads the version resource through the held handle with
// positioned reads, then returns the handle's file pointer to the start, where
// the open left it for the verification. A file with no version resource, or
// one that does not parse, has none.
func heldVersion(file windows.Handle) (imageVersion, error) {
	version, err := readVersionResource(versionSource(file))
	//unchecked: the pointer is restored for a later reader of the handle; the positioned reads above do not depend on it
	windows.Seek(file, 0, io.SeekStart)
	return version, err
}

// versionSource is the reader heldVersion parses; tests make it fail.
var versionSource = func(file windows.Handle) io.ReaderAt { return heldFile(file) }

// errUnreadable marks a read the operating system failed, as distinct from a
// resource that is absent, truncated or malformed.
var errUnreadable = errors.New("the file could not be read")

// heldFile reads an open, synchronous file handle at an offset. Reading past
// the end is io.EOF; any other failure wraps errUnreadable.
type heldFile windows.Handle

func (h heldFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	var done uint32
	at := windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(off >> 32)}
	err := windows.ReadFile(windows.Handle(h), p, &done, &at)
	if err == windows.ERROR_HANDLE_EOF || err == nil && int(done) < len(p) {
		return int(done), io.EOF
	}
	if err != nil {
		return int(done), fmt.Errorf("%w: %w", errUnreadable, err)
	}
	return int(done), nil
}
