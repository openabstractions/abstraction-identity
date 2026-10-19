//go:build unix

package privatedir

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/unix"
)

// betweenMakeAndOpen, when set, runs between mkdirat and openat; tests swap
// the entry there.
var betweenMakeAndOpen func(path string)

func makeAt(ctx context.Context, parent fileid.Handle, name string) (fileid.Handle, error) {
	dir := int(parent.File().Fd())
	path := filepath.Join(parent.FileID().Path(), name)
	if err := unix.Mkdirat(dir, name, 0o700); err != nil {
		return fileid.Handle{}, &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if betweenMakeAndOpen != nil {
		betweenMakeAndOpen(path)
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		// Nothing proves the entry is the folder this call made.
		return fileid.Handle{}, fmt.Errorf("%w: %s was made but cannot be opened as itself, and is left as it is: %v", ErrNotPrivate, path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	refuse := func(why error) (fileid.Handle, error) {
		return fileid.Handle{}, errors.Join(fmt.Errorf("%w: %s: %v", ErrNotPrivate, path, why), removeMade(dir, name, path, f), f.Close())
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return refuse(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Geteuid() {
		// Another account's folder, swapped in: not this call's to remove.
		f.Close()
		return fileid.Handle{}, fmt.Errorf("%w: %s is owned by uid %d and is left as it is", ErrNotPrivate, path, st.Uid)
	}
	// Mode 0700 whatever the umask, as Make gives it.
	if err := unix.Fchmod(fd, 0o700); err != nil {
		return refuse(err)
	}
	if err := unix.Fstat(fd, &st); err != nil {
		return refuse(err)
	}
	if st.Mode&0o7777 != 0o700 || st.Nlink != 2 {
		return refuse(fmt.Errorf("mode %#o with %d links, not an empty 0700 folder", st.Mode&0o7777, st.Nlink))
	}
	if err := createdACL(fd); err != nil {
		return refuse(err)
	}
	h, err := fileid.FromFile(ctx, f)
	if err != nil {
		return refuse(err)
	}
	f.Close()
	return h, nil
}

// removeMade removes name only while the parent's entry is still the folder
// f holds; any other state is left alone and named in the error.
func removeMade(dir int, name, path string, f *os.File) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &held); err != nil {
		return fmt.Errorf("%s is left as it is: %w", path, err)
	}
	if err := unix.Fstatat(dir, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("%s is left as it is: %w", path, err)
	}
	if held.Dev != named.Dev || held.Ino != named.Ino {
		return fmt.Errorf("%s now names another entry and is left as it is", path)
	}
	if err := unix.Unlinkat(dir, name, unix.AT_REMOVEDIR); err != nil {
		return fmt.Errorf("%s is left as it is: %w", path, err)
	}
	return nil
}
