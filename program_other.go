//go:build !windows

package identity

import (
	"fmt"
	"io/fs"
)

func packagePathByFullName(string) (string, error) {
	return "", fmt.Errorf("%w: %w", errNoPackages, fs.ErrNotExist)
}

// appExecLinkTarget is false: app execution aliases are Windows only.
func appExecLinkTarget(string) (string, bool) { return "", false }

func packageRootDir() (string, error) { return "", errNoPackages }

func packageOriginTrusted(string) (bool, error) { return false, nil }
