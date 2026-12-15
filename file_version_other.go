//go:build !windows

package identity

import "os"

// HeldFileVersion is unimplemented on this platform; macOS reads
// CFBundleVersion once its developer-machine check exists.
func HeldFileVersion(*os.File) (FileVersion, bool, error) {
	return FileVersion{}, false, ErrUnimplemented
}
