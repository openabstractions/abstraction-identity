//go:build !oa_identitytest && windows

package identity

import "golang.org/x/sys/windows"

// identityTestTrust answers nothing outside oa_identitytest builds: every
// peer's Code is Windows' own verdict.
func identityTestTrust(windows.Handle) (Code, bool) { return Code{}, false }
