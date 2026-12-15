//go:build oa_identitytest && windows

package identity

import (
	"os"
	"path/filepath"
	"strings"
)

// In a runtime built with oa_identitytest, OA_IDENTITYTEST_MACHINE_OWNED
// names one folder whose files count as owned and changed only by machine
// owners. A test that starts such a runtime as its own child sets it.
func init() {
	dir := os.Getenv("OA_IDENTITYTEST_MACHINE_OWNED")
	if !filepath.IsAbs(dir) {
		return
	}
	root := strings.ToLower(filepath.Clean(dir)) + string(filepath.Separator)
	saved := machineOwnedFile
	machineOwnedFile = func(path string) error {
		if strings.HasPrefix(strings.ToLower(filepath.Clean(path)), root) {
			return nil
		}
		return saved(path)
	}
}
