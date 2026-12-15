//go:build !windows && !darwin && !linux

package fileid

import (
	"context"
	"errors"
)

// localPath is LocalPath on systems other than Windows, macOS and Linux:
// every nonempty path is local. Telling an NFS, SMB or CIFS mount apart is
// not done there.
func localPath(path string) error {
	if path == "" {
		return errors.New("identity: empty path")
	}
	return nil
}

// localPathContext is localPath; it reads no volume that could stall.
func localPathContext(_ context.Context, path string) error { return localPath(path) }
