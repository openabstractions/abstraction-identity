//go:build windows

package identity

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// procGetFileInformationByName reads a file's metadata by its name without
// opening a handle (Windows 11 24H2 and Windows Server 2025 on).
var procGetFileInformationByName = modkernel32.NewProc("GetFileInformationByName")

// fileStatBasicByNameInfo is FILE_INFO_BY_NAME_CLASS FileStatBasicByNameInfo.
const fileStatBasicByNameInfo = 3

// fileStatBasicInformation is FILE_STAT_BASIC_INFORMATION. Times count
// 100-nanosecond intervals since 1601.
type fileStatBasicInformation struct {
	FileID                int64
	CreationTime          int64
	LastAccessTime        int64
	LastWriteTime         int64
	ChangeTime            int64
	AllocationSize        int64
	EndOfFile             int64
	FileAttributes        uint32
	ReparseTag            uint32
	NumberOfLinks         uint32
	DeviceType            uint32
	DeviceCharacteristics uint32
	Reserved              uint32
	VolumeSerialNumber    uint64
	FileID128             [16]byte
}

// pathStampInputs reads the stamp readStampInputs reads from a handle, by the
// file's name: the volume serial number and 128-bit file ID in FileKeyOf's
// form, the size, LastWriteTime and ChangeTime. ok is false where Windows has
// no GetFileInformationByName, for a failed read, a folder and a reparse
// point, whose stamp is read through an opened handle instead.
func pathStampInputs(path string) (stampInputs, bool) {
	if procGetFileInformationByName.Find() != nil {
		return stampInputs{}, false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return stampInputs{}, false
	}
	var info fileStatBasicInformation
	r, _, _ := procGetFileInformationByName.Call(uintptr(unsafe.Pointer(p)), fileStatBasicByNameInfo,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if r == 0 || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return stampInputs{}, false
	}
	return stampInputs{
		identity: fmt.Sprintf("%016x-%x", info.VolumeSerialNumber, info.FileID128),
		size:     info.EndOfFile,
		modified: info.LastWriteTime,
		changed:  info.ChangeTime,
	}, true
}
