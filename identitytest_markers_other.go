//go:build oa_identitytest && !windows

package identity

import "errors"

// identityTestHeld is the refusal of a file another process holds.
var identityTestHeld = errors.New("the file is held by another process")
