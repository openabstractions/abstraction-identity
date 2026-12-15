package identity

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// HeldFileVersion reads the held program's FileVersion from its
// VS_FIXEDFILEINFO through the handle. ok is false for an image with no
// version resource or one that does not parse; err reports a read the
// operating system failed.
func HeldFileVersion(f *os.File) (version FileVersion, ok bool, err error) {
	read, err := heldVersion(windows.Handle(f.Fd()))
	if errors.Is(err, errUnreadable) {
		return FileVersion{}, false, err
	}
	if err != nil {
		return FileVersion{}, false, nil
	}
	return read.fileVersion, read.hasFileVersion, nil
}
