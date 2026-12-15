//go:build unix

package identity

import "os"

// holdContent keeps no stamp on Unix: a shared writable mapping may change a
// page that is still dirty without a new change time, and no hold shuts it
// out, so every digest is read again.
func holdContent(*os.File) (stamp string, still func() bool, release func(), keep func(string, int64)) {
	return "", nil, nil, nil
}

// heldStamp keeps no stamp on Unix, for holdContent's reason.
func heldStamp(*os.File) (string, func() bool) { return "", nil }
