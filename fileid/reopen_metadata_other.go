//go:build !windows

package fileid

import (
	"errors"
	"fmt"
	"os"
)

// ReopenMetadata opens a Windows security metadata handle for a held object.
func ReopenMetadata(*os.File) (*os.File, error) {
	return nil, fmt.Errorf("fileid: reopen metadata: %w", errors.ErrUnsupported)
}
