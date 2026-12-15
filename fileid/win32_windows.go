//go:build windows

package fileid

// Win32 entry points the path functions need that golang.org/x/sys/windows
// does not already wrap, and the Windows spelling rules they apply.

import (
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/winpath"
)

var modkernel32 = windows.NewLazySystemDLL("kernel32.dll")

func init() {
	// A short DOS 8.3 name component and its long-form spelling name the
	// same file. This concept exists only on Windows; this is the one
	// platform where canonicalProgramPath does more than return its argument.
	canonicalProgramPath = func(path string) string {
		if !HasShortNameComponent(path) || localPath(path) != nil {
			// A path with no component shaped like a short alias has none
			// to expand, and a program on a share or a device name is never
			// read here.
			return path
		}
		observeOpen(path)
		if long, err := winpath.Long(path); err == nil {
			return long
		}
		// A file that does not exist yet keeps its own spelling, below the
		// deepest folder that exists, which reads in its long form: a short
		// alias in an existing part of the path never survives into a stored
		// spelling (UnresolvedShortName covers the part that does not exist).
		dir, rest := filepath.Dir(path), filepath.Base(path)
		for dir != filepath.Dir(dir) {
			if long, err := winpath.Long(dir); err == nil {
				return filepath.Join(long, rest)
			}
			rest = filepath.Join(filepath.Base(dir), rest)
			dir = filepath.Dir(dir)
		}
		return path
	}
}
