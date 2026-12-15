package fileid

// changeTimeSealedLinux are the statfs types of the local Linux file systems
// whose change time the kernel sets on every write and no program can set
// back: ext2, ext3 and ext4, XFS, Btrfs, ZFS, F2FS and tmpfs.
var changeTimeSealedLinux = map[int64]bool{
	0xef53: true, 0x58465342: true, 0x9123683e: true, 0x2fc12fc1: true, 0xf2f52010: true, 0x01021994: true,
}

// sealedLinuxType reports whether a Linux statfs type is one of
// changeTimeSealedLinux.
func sealedLinuxType(fsType int64) bool { return changeTimeSealedLinux[fsType] }

// sealedDarwinType reports whether a macOS file system, named as statfs
// names it, seals its files' change time: APFS or HFS+ on a local volume.
func sealedDarwinType(name string, local bool) bool {
	return local && (name == "apfs" || name == "hfs")
}
