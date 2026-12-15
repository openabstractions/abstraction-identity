//go:build unix

package trustedpath

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/unix"
)

// walkRoot is the folder a walk starts from. Tests start below it.
var walkRoot = "/"

// CheckFile reports whether path is a regular file only owners can change:
// it opens each component from the root without following links, and every
// folder must be a directory and the file a regular file, each owned by one
// of owners and writable by neither its group nor others. A link anywhere is
// refused.
func CheckFile(path string, owners Owners) error {
	return check(path, owners, false)
}

// CheckExecutable is CheckFile for a program a caller will start.
func CheckExecutable(path string, owners Owners) error { return CheckFile(path, owners) }

// CheckFileWithin is CheckFile for a path inside root.
func CheckFileWithin(path, root string, owners Owners) error {
	if !within(path, root) {
		return fmt.Errorf("%w: %s is outside %s", ErrUntrusted, path, root)
	}
	return CheckFile(path, owners)
}

// CheckFolderWithin reports whether the folder root and every folder above
// it are directories only owners can change, as CheckFile checks folders.
func CheckFolderWithin(root string, owners Owners) error {
	return check(root, owners, true)
}

// ForeignCapabilities lists nothing on Linux and macOS.
func ForeignCapabilities(root string) []string { return nil }

func within(path, root string) bool {
	inside, err := fileid.Within(path, root)
	return err == nil && inside
}

// components splits a clean absolute path into its names.
func components(path string) []string {
	if path == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(path, "/"), "/")
}

func check(path string, owners Owners, folder bool) error {
	untrusted := func(why string) error { return fmt.Errorf("%w: %s: %s", ErrUntrusted, path, why) }
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return untrusted("not a clean absolute path")
	}
	rootParts, pathParts := components(walkRoot), components(path)
	if len(pathParts) < len(rootParts) || !slices.Equal(pathParts[:len(rootParts)], rootParts) {
		return untrusted("outside the walk root")
	}
	fd, err := unix.Open(walkRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return untrusted(err.Error())
	}
	defer func() { unix.Close(fd) }()
	if err := owned(fd, owners, true); err != nil {
		return untrusted(walkRoot + " " + err.Error())
	}
	parts := pathParts[len(rootParts):]
	for i, name := range parts {
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if !last || folder {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, name, flags, 0)
		if err != nil {
			return untrusted(name + ": " + err.Error())
		}
		unix.Close(fd)
		fd = next
		if err := owned(fd, owners, !last || folder); err != nil {
			return untrusted(name + " " + err.Error())
		}
	}
	return nil
}

// owned checks one open component: its type, owner and mode. A component
// owned by one of owners.UIDs counts only on a mount machineMount accepts.
func owned(fd int, owners Owners, dir bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	kind := uint32(st.Mode) & unix.S_IFMT
	if dir && kind != unix.S_IFDIR || !dir && kind != unix.S_IFREG {
		return fmt.Errorf("is not a %s", map[bool]string{true: "directory", false: "regular file"}[dir])
	}
	if uint32(st.Mode)&0o022 != 0 {
		return fmt.Errorf("is writable by its group or others")
	}
	if owners.Account && int(st.Uid) == os.Getuid() {
		return nil
	}
	if !slices.Contains(owners.UIDs, st.Uid) {
		return fmt.Errorf("is owned by uid %d", st.Uid)
	}
	return machineMount(fd)
}
