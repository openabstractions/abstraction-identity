//go:build !windows

package recordfile

import "os"

// Open opens a record at the caller's path for reading. The caller decides
// which paths it may access. On Windows the opened file shares read, write
// and delete access, so replacement may publish a successor while the held
// file still reads the previous contents.
func Open(path string) (*os.File, error) { return os.Open(path) }
