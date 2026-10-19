//go:build unix && !darwin

package privatedir

// extendedACL is nil off macOS: on Linux a POSIX ACL's mask is the group
// bits checkHeldParent reads.
func extendedACL(int) error { return nil }
