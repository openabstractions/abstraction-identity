//go:build unix

package identity

import (
	"fmt"
	"os"
	"syscall"
)

// pathStampInputs reads the stamp readStampInputs reads from a descriptor, by
// the file's name (stat, following links as the open does). ok is false for a
// failed read and anything but a regular file.
func pathStampInputs(path string) (stampInputs, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return stampInputs{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return stampInputs{}, false
	}
	changed, born := pathChangeTimes(path, st)
	return stampInputs{
		identity: fmt.Sprintf("%x-%x", uint64(st.Dev), uint64(st.Ino)),
		size:     info.Size(),
		modified: info.ModTime().UnixNano(),
		changed:  changed,
		born:     born,
	}, true
}
