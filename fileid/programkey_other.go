//go:build !darwin && !linux && !windows

package fileid

import "errors"

// programFileKey has no link-refusing open on this platform. A subject
// compares by name.
func programFileKey(string) (string, error) {
	return "", errors.New("fileid: no link-refusing file key on this platform")
}
