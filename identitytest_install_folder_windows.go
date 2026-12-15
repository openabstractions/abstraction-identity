//go:build oa_identitytest && windows

package identity

import (
	"os"
	"path/filepath"
)

// In a program built with oa_identitytest, OA_IDENTITYTEST_INSTALL_FOLDER
// turns Developer Mode on; the program's main package names the folder with
// SetInstallFolderSource after the storage layout registered its own.
func init() {
	dir := os.Getenv("OA_IDENTITYTEST_INSTALL_FOLDER")
	if !filepath.IsAbs(dir) {
		return
	}
	developerMode = func() bool { return true }
}
