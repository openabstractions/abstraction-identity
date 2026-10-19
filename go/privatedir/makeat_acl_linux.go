package privatedir

import (
	"errors"

	"golang.org/x/sys/unix"
)

// createdACL refuses a folder carrying an access or a default ACL, which a
// parent's default ACL gives a new folder.
func createdACL(fd int) error {
	for _, attr := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, err := unix.Fgetxattr(fd, attr, nil)
		switch {
		case err == nil:
			return errors.New("it carries an ACL (" + attr + ")")
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		default:
			return err
		}
	}
	return nil
}
