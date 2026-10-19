//go:build !darwin || !cgo

package identity

// processGeneration has no pidversion to read on this build [ID-M8].
func processGeneration(int) (uint32, error) { return 0, errNoGeneration }
