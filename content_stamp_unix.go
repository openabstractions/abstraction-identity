//go:build unix

package identity

// contentStamp is the FileStamp of program read through an opened handle.
func contentStamp(program string) (string, bool) {
	stamp := ProgramStamp(program)
	return stamp, stamp != ""
}
