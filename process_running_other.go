//go:build !windows && !linux && !darwin

package identity

// processEnded is false: an ended process gives up its id with its times,
// except to the parent that has not collected it.
func processEnded(int) bool { return false }
