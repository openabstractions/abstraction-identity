package identity

import (
	"path/filepath"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// ContentStamp names one content of the local regular file at program: a key
// that changes with every change to the file's bytes and that no caller
// allowed to write the file can put back. On Windows it is the volume serial
// number, the file ID and the change number the volume's journal gives the
// file (fileid.FileUSN). On Unix it is FileStamp, whose change time only a
// change of the system clock sets back. ok is false for a relative path, a
// path the older path functions refuse, a file that cannot be read, a volume
// without a change journal and a platform without either; a caller then has
// no key and reads the file's bytes instead. Compare stamps only for
// equality.
func ContentStamp(program string) (stamp string, ok bool) {
	if !filepath.IsAbs(program) || fileid.OlderPath(program) != nil {
		return "", false
	}
	return contentStamp(program)
}
