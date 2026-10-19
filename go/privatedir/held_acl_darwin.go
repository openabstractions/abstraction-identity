//go:build darwin && cgo

package privatedir

/*
#include <fcntl.h>
#include <sys/stat.h>

static int privatedir_extended_acl(int fd) {
    struct stat st;
    filesec_t security = filesec_init();
    if (security == NULL) {
        return -1;
    }
    int present = 0;
    int result = -1;
    if (fstatx_np(fd, &st, security) == 0 && filesec_query_property(security, FILESEC_ACL, &present) == 0) {
        result = present ? 1 : 0;
    }
    filesec_free(security);
    return result;
}
*/
import "C"

import "errors"

// extendedACL refuses a folder with an extended ACL, which can grant another
// account entry changes the mode bits do not show, and a folder whose ACL
// cannot be read.
func extendedACL(fd int) error {
	switch C.privatedir_extended_acl(C.int(fd)) {
	case 0:
		return nil
	case 1:
		return errors.New("it has an extended ACL")
	}
	return errors.New("its ACL cannot be read")
}
