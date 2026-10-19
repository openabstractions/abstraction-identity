package recordfile

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func heldByAnother(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// replace renames through os.Root when both names share a folder, because
// Root.Rename asks for POSIX replacement and falls back to the classic one
// on a file system without it. os.Rename uses the classic replacement,
// which a reader that shares delete still refuses.
func replace(from, to string) error {
	dir := filepath.Dir(to)
	if filepath.Dir(from) != dir {
		return os.Rename(from, to)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Rename(filepath.Base(from), filepath.Base(to)); err != nil {
		var link *os.LinkError
		if errors.As(err, &link) {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: link.Err}
		}
		return err
	}
	return nil
}
