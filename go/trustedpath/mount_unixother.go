//go:build unix && !linux && !darwin

package trustedpath

import "errors"

// machineMount accepts no mount on a platform whose mount flags this
// package does not read.
func machineMount(fd int) error {
	return errors.New("is on a mount whose owners this platform's check does not read")
}
