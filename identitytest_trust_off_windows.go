//go:build !oa_identitytest && windows

package identity

import "golang.org/x/sys/windows"

// identityTestTrust answers nothing outside oa_identitytest builds: every
// peer's Code is Windows' own verdict.
func identityTestTrust(windows.Handle) (Code, bool) { return Code{}, false }

// identityTestKeys answers nothing outside oa_identitytest builds.
func identityTestKeys(windows.Handle) SignerKeys { return SignerKeys{} }
func identityTestCodeCheckFailure(string) error  { return nil }

func identityTestImageReadFailure(string) bool { return false }
