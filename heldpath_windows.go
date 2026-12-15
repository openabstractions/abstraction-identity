//go:build windows

package identity

import (
	"os"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// heldFilePath is the path a check by path reads to reach the file f holds:
// the kernel's final path of f's handle (fileid.FinalPath), after junctions,
// symbolic links and 8.3 aliases, which names no link. A name that ends in a
// dot or a space keeps its \\?\ spelling, so the path reads as that file.
// The opener decides whether rename is allowed. Signature verification uses
// this name as a native policy hint and reads evidence from the held file and
// trust state.
// ok is false when the handle cannot be named.
func heldFilePath(f *os.File, _ string) (path string, ok bool) {
	final, err := fileid.FinalPath(windows.Handle(f.Fd()))
	if err != nil {
		return "", false
	}
	return final, true
}
