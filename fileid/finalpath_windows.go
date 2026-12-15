package fileid

import (
	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/winpath"
)

// FinalPath is the normalized DOS path the kernel reports for an open handle
// (GetFinalPathNameByHandle), after junctions and symbolic links, spelled as
// Win32 reads it: without the \\?\ prefix, which it keeps while a component
// ends in a dot or a space (winpath.Verbatim), the one spelling that keeps
// such a name. SameName and SamePathName meet this reading only with the
// file's own name. A file on a network share reads UNC\server\share\... in this
// form. It is the one reading of a handle's name every package takes.
func FinalPath(h windows.Handle) (string, error) {
	final, err := winpath.FinalPath(h)
	if err != nil {
		return "", err
	}
	return winpath.Verbatim(final), nil
}
