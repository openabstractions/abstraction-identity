//go:build !linux

package privatedir

import (
	"errors"
	"fmt"
	"os"
)

// CheckHeldChain refuses when another account may change what path names;
// this system has no such check yet, and the error wraps
// errors.ErrUnsupported.
func CheckHeldChain(_ *os.File, path string) error {
	return fmt.Errorf("privatedir: the folder chain of %s: %w", path, errors.ErrUnsupported)
}

// PersonalGroup reports whether gid is this account's own group; it is
// false on this system.
func PersonalGroup(int) bool { return false }
