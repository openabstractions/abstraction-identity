//go:build !windows

package identity

import "errors"

func packagePathByFullName(string) (string, error) {
	return "", errors.New("identity: MSIX packages are Windows only")
}

// appExecLinkTarget is false: app execution aliases are Windows only.
func appExecLinkTarget(string) (string, bool) { return "", false }
