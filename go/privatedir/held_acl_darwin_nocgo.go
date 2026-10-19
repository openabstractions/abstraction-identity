//go:build darwin && !cgo

package privatedir

import "errors"

// extendedACL refuses every folder in a build without the system binding
// that reads a macOS ACL.
func extendedACL(int) error {
	return errors.New("this build cannot read its ACL")
}
