//go:build unix && !linux

package privatedir

// createdACL refuses a folder with an extended ACL on macOS, where a
// parent's inheriting entries apply at mkdirat; elsewhere it is nil.
func createdACL(fd int) error { return extendedACL(fd) }
