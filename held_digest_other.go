//go:build !unix && !windows

package identity

import "os"

// holdContent has no stamp on a platform without file identity.
func holdContent(*os.File) (string, func() bool, func(), func(string, int64)) {
	return "", nil, nil, nil
}

// heldStamp has no stamp on a platform without file identity.
func heldStamp(*os.File) (string, func() bool) { return "", nil }
