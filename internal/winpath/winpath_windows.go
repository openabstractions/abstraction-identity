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
// network share reads UNC\server\share\... in this form. Verbatim spells
// it for an open.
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

// Verbatim is a drive-absolute path the kernel reported, such as a process
// image path, spelled so Win32 reads it as written: with the \\?\ prefix
// when a component ends in a dot or a space, which Win32 path parsing would
// strip to name another file. Every other path comes back unchanged.
func Verbatim(path string) string {
	if strings.HasPrefix(path, `\\`) || len(path) < 3 || path[1] != ':' || path[2] != '\\' {
		return path
	}
	return trimVerbatim(`\\?\` + path)
}

// trimVerbatim removes the \\?\ prefix from path unless a component of the
// rest ends in a dot or a space.
func trimVerbatim(path string) string {
	rest, ok := strings.CutPrefix(path, `\\?\`)
	if !ok {
		return path
	}
	for _, part := range strings.Split(rest, `\`) {
		if part != "" && (strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")) {
			return path
		}
	}
	return rest
}

// Long expands the short DOS components of an existing path without its
// \\?\ prefix, which it keeps when a component ends in a dot or a space:
// Win32 path parsing strips those, so without the prefix such a path names
// another file. A failure is returned; the caller refuses rather than guessing.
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
	return trimVerbatim(windows.UTF16ToString(buf[:n])), nil
}
