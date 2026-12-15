// Package guard holds testisolation's checks with no side effect, for
// production code that must tell the installed runtime and the account's
// own folders from a test's. Only testisolation's init changes a
// process's environment; importing guard changes nothing.
package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// AlsoInstalled names one more endpoint to treat as the installed one, for
// the proof that no test reaches it.
const AlsoInstalled = "OA_TEST_INSTALLED_ENDPOINT"

// installed is the whole name of the installed runtime's pipe: the user form
// with its account SID or the machine form, each with an optional version.
// A test runtime named under the same prefix, such as
// openabstractions-user-<SID>-plug-123-runtime, is not the installed one.
var installed = regexp.MustCompile(`(?i)(^|[\\/])openabstractions-(user-S(-[0-9]+)+|machine)-runtime(-v[0-9]+)?[. ]*$`)

// Installed reports whether endpoint is the installed runtime's endpoint.
func Installed(endpoint string) bool {
	also := os.Getenv(AlsoInstalled)
	return installed.MatchString(endpoint) || also != "" && endpoint == also
}

// AccountFolders refuses, inside a test binary, any of paths that is, or lies in,
// one of real, the folders where the person's own records live: a test that
// would read or write them gets one sentence naming use, the helper that
// gives it folders of its own. Outside a test binary it answers nil.
func AccountFolders(real []string, use string, paths ...string) error {
	if !testing.Testing() {
		return nil
	}
	for _, path := range paths {
		if path == "" || !filepath.IsAbs(path) {
			continue
		}
		for _, folder := range real {
			if folder == "" || !filepath.IsAbs(folder) {
				continue
			}
			// The folder itself counts, as does anything inside it.
			inside := fileid.SamePathName(filepath.Clean(path), filepath.Clean(folder))
			if !inside {
				var err error
				if inside, err = fileid.Within(path, folder); err != nil {
					inside = fileid.PathNameWithin(filepath.Clean(path), filepath.Clean(folder))
				}
			}
			if inside {
				return fmt.Errorf("this test would use %s, a folder of the person's own records; tests use their own folders: %s", path, use)
			}
		}
	}
	return nil
}
