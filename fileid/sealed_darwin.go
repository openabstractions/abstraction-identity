//go:build darwin

package fileid

import "golang.org/x/sys/unix"

// ChangeTimeSealed reports whether the file open at fd lies on a local file
// system whose change time marks every write and no program can set: APFS
// or HFS+ on a local volume. Every other type, FAT, exFAT, network file
// systems and unknown types included, answers false, as does a failed read.
func ChangeTimeSealed(fd int) bool {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return false
	}
	return sealedDarwinType(unix.ByteSliceToString(st.Fstypename[:]), st.Flags&unix.MNT_LOCAL != 0)
}
