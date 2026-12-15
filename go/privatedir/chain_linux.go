package privatedir

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The account databases PersonalGroup reads; tests replace them.
var (
	groupDatabase  = "/etc/group"
	passwdDatabase = "/etc/passwd"
)

// CheckHeldChain refuses when another account may change what path names:
// file, held open at path, and each folder from path's folder up to /. It
// opens path's folder, proves file is the entry there, and climbs through
// ".." on held descriptors, so links play no part above the folder. Each of
// them must be owned by this account or root. A component others may write
// refuses unless it is a sticky folder. A component its group may write
// refuses unless it is a sticky folder or the group is this account's
// personal group (PersonalGroup) and the component carries no access ACL.
// With an access ACL the group bits are its mask, so group write refuses.
// The error names the component.
func CheckHeldChain(file *os.File, path string) error {
	if file == nil {
		return ErrNotPrivate
	}
	var held unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return &os.PathError{Op: "stat held file", Path: path, Err: err}
	}
	if err := checkChainComponent(int(file.Fd()), path, held); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open folder", Path: dir, Err: err}
	}
	var entry unix.Stat_t
	if err := unix.Fstatat(fd, filepath.Base(path), &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil || entry.Dev != held.Dev || entry.Ino != held.Ino {
		_ = unix.Close(fd)
		return errors.Join(fmt.Errorf("%w: %s is no longer the held file", ErrNotPrivate, path), err)
	}
	name := dir
	for {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return &os.PathError{Op: "stat folder", Path: name, Err: err}
		}
		if err := checkChainComponent(fd, name, st); err != nil {
			_ = unix.Close(fd)
			return err
		}
		parent, err := unix.Openat(fd, "..", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if err != nil {
			return &os.PathError{Op: "open folder", Path: filepath.Dir(name), Err: err}
		}
		var up unix.Stat_t
		if err := unix.Fstat(parent, &up); err != nil {
			_ = unix.Close(parent)
			return &os.PathError{Op: "stat folder", Path: filepath.Dir(name), Err: err}
		}
		if up.Dev == st.Dev && up.Ino == st.Ino {
			return unix.Close(parent)
		}
		fd, name = parent, filepath.Dir(name)
	}
}

func checkChainComponent(fd int, name string, st unix.Stat_t) error {
	refuse := func(reason string) error {
		return fmt.Errorf("%w: %s is shared with another account: %s", ErrNotPrivate, name, reason)
	}
	euid := os.Geteuid()
	if int(st.Uid) != euid && st.Uid != 0 {
		return refuse(fmt.Sprintf("it is owned by uid %d, neither %d nor root", st.Uid, euid))
	}
	sticky := st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&unix.S_ISVTX != 0
	if st.Mode&0o002 != 0 && !sticky {
		return refuse(fmt.Sprintf("others may write it (mode %#o)", st.Mode&0o7777))
	}
	if st.Mode&0o020 == 0 || sticky {
		return nil
	}
	if acl, err := accessACL(fd); err != nil || acl {
		return errors.Join(refuse(fmt.Sprintf("its ACL may let another account write it (mode %#o); chmod g-w %s", st.Mode&0o7777, name)), err)
	}
	if !PersonalGroup(int(st.Gid)) {
		return refuse(fmt.Sprintf("group %d may write it and is not this account's own group; chmod g-w %s", st.Gid, name))
	}
	return nil
}

// accessACL reports whether fd carries a POSIX access ACL.
func accessACL(fd int) (bool, error) {
	_, err := unix.Fgetxattr(fd, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return false, nil
	}
	return false, err
}

// PersonalGroup reports whether gid is this account's own group, as user
// private groups make it: gid equals this account's uid and primary gid,
// the group database lists the group with no member other than this
// account, and no other account has it as its primary group. A group the
// databases do not list is not the account's own.
func PersonalGroup(gid int) bool {
	uid := os.Geteuid()
	if gid != uid || gid != os.Getegid() {
		return false
	}
	me, listed := "", false
	if err := eachDatabaseLine(passwdDatabase, func(f []string) bool {
		if len(f) < 4 {
			return true
		}
		u, _ := strconv.Atoi(f[2])
		g, _ := strconv.Atoi(f[3])
		if u == uid {
			me = f[0]
		} else if g == gid {
			listed = false
			me = ""
			return false
		}
		return true
	}); err != nil || me == "" {
		return false
	}
	_ = eachDatabaseLine(groupDatabase, func(f []string) bool {
		if len(f) < 4 {
			return true
		}
		if g, _ := strconv.Atoi(f[2]); g != gid {
			return true
		}
		listed = true
		for _, member := range strings.Split(f[3], ",") {
			if member != "" && member != me {
				listed = false
				return false
			}
		}
		return true
	})
	return listed
}

// eachDatabaseLine calls row with each line of an account database split
// at its colons until row answers false.
func eachDatabaseLine(path string, row func([]string) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := scan.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !row(strings.Split(line, ":")) {
			return nil
		}
	}
	return scan.Err()
}
