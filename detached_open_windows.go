package identity

import "os"

// openDetachedSignature opens path for reading.
func openDetachedSignature(path string) (*os.File, error) { return os.Open(path) }
