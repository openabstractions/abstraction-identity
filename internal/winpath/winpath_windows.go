// Package winpath owns the two Windows path spellings identity and fileid
// both read: the kernel's final path of an open handle and the long spelling
// of an existing path.
package winpath

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// GetFinalPathNameByHandle flags: the normalized DOS-drive form, which is what
// QueryFullProcessImageName also returns, so the two are comparable.
const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

// FinalPath is the normalized DOS path the kernel reports for an open handle,
// after junctions and symbolic links, without its \\?\ prefix. A file on a
// network share reads UNC\server\share\... in this form.
func FinalPath(file windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(file, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
	if err != nil {
		return "", fmt.Errorf("the verified file could no longer be named: %w", err)
	}
	if n == 0 || n >= uint32(len(buf)) {
		return "", fmt.Errorf("the verified file path exceeds the buffer")
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
}

// Long expands the short DOS components of an existing path without its
// \\?\ prefix. A failure is returned; the caller refuses rather than guessing.
func Long(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	if n == 0 || n >= uint32(len(buf)) {
		return "", fmt.Errorf("image path exceeds the buffer")
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
}
