//go:build !windows

package identity

// DeveloperModeOn is false on every platform but Windows.
func DeveloperModeOn() bool { return false }
