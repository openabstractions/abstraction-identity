package identity

import "os"

// OpenProgramFile opens a program file to read its bytes and signature
// through the one handle. On Windows the handle excludes writers and lets an
// updater rename or delete the file, so a running program can be replaced
// while it is read; a rename or delete leaves the handle's bytes as they were.
func OpenProgramFile(path string) (*os.File, error) { return openSignatureFile(path) }
