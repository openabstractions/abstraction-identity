package fileid

import "testing"

// Only the listed local file systems seal a file's change time. FAT,
// exFAT, NTFS through a driver, network and user-space file systems and
// any type not listed are unsealed, and their files are proved alongside
// their load.
func TestOnlyListedFileSystemsSealTheChangeTime(t *testing.T) {
	for fsType, want := range map[int64]bool{
		0xef53: true, 0x58465342: true, 0x9123683e: true, 0x2fc12fc1: true, 0xf2f52010: true, 0x01021994: true,
		0x4d44: false, 0x2011bab0: false, 0x5346544e: false, 0x6969: false, 0xfe534d42: false, 0x65735546: false, 0x12345678: false,
	} {
		if got := sealedLinuxType(fsType); got != want {
			t.Errorf("Linux file system %#x: sealed %v, want %v", fsType, got, want)
		}
	}
	for _, c := range []struct {
		name  string
		local bool
		want  bool
	}{
		{"apfs", true, true}, {"hfs", true, true}, {"apfs", false, false},
		{"msdos", true, false}, {"exfat", true, false}, {"smbfs", false, false}, {"nfs", false, false}, {"macfuse", true, false}, {"unknownfs", true, false},
	} {
		if got := sealedDarwinType(c.name, c.local); got != c.want {
			t.Errorf("macOS file system %s (local %v): sealed %v, want %v", c.name, c.local, got, c.want)
		}
	}
}
