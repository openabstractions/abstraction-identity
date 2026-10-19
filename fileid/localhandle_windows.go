package fileid

import (
	"context"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var queryVolumeInformationFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryVolumeInformationFile")

const (
	fileFsDeviceInformation        = 4    // FS_INFORMATION_CLASS FileFsDeviceInformation
	fileDeviceNetworkFileSystem    = 0x14 // FILE_DEVICE_NETWORK_FILE_SYSTEM
	fileRemoteDeviceCharacteristic = 0x10 // FILE_REMOTE_DEVICE
)

// localHandle reads the device h's open file lies on, through the handle
// (FileFsDeviceInformation), and refuses a remote device or a network file
// system: the drive-type refusal LocalPath applies to a spelling, read from
// the handle (CAS-LOCAL-HANDLE ruling 3).
// ABI: learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvolumeinformationfile
func localHandle(_ context.Context, h Handle) error {
	var info struct{ DeviceType, Characteristics uint32 }
	var iosb windows.IO_STATUS_BLOCK
	status, _, _ := queryVolumeInformationFile.Call(h.f.Fd(), uintptr(unsafe.Pointer(&iosb)),
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), fileFsDeviceInformation)
	if windows.NTStatus(status) != windows.STATUS_SUCCESS {
		return &NotLocalPathError{Path: h.id.path, Reason: "its volume cannot be read: " + windows.NTStatus(status).Error()}
	}
	if info.Characteristics&fileRemoteDeviceCharacteristic != 0 || info.DeviceType == fileDeviceNetworkFileSystem {
		return &NotLocalPathError{Path: h.id.path, Reason: fmt.Sprintf("a network volume (device type %#x)", info.DeviceType)}
	}
	return nil
}
