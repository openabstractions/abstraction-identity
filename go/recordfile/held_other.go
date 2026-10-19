//go:build !windows

package recordfile

import "os"

func heldByAnother(error) bool { return false }

func replace(from, to string) error { return os.Rename(from, to) }
