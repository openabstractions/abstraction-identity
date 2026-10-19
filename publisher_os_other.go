//go:build !windows

package identity

// operatingSystemProgram is false on macOS and Linux: an Apple platform
// binary carries no team id, so it names no publisher (PublisherOfCode).
func operatingSystemProgram(string) bool { return false }
