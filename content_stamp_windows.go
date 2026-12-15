//go:build windows

package identity

import (
	"strconv"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// contentStamp opens program through the signature opener, which lets no one
// write it while it is held, and reads its file key and change number.
func contentStamp(program string) (string, bool) {
	f, err := openSignatureFile(program)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	key, err := FileKeyOf(f)
	if err != nil {
		return "", false
	}
	usn, err := fileid.FileUSN(windows.Handle(f.Fd()))
	if err != nil {
		return "", false
	}
	return key + "|" + strconv.FormatUint(usn, 10), true
}
