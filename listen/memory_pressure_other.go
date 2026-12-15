//go:build !windows && !linux

package listen

// watchMemoryPressure reports no pressure where this build reads no OS event.
func watchMemoryPressure(func(bool)) bool { return false }
