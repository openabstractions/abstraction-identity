//go:build oa_identitytest && windows

package identity

import "golang.org/x/sys/windows"

// identityTestHeld is the refusal of a file another process holds.
var identityTestHeld error = windows.ERROR_SHARING_VIOLATION
