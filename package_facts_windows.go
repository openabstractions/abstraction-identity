package identity

import (
	"errors"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// GetStagedPackageOrigin is exported by kernelbase.dll, behind the appmodel
// runtime API set.
var procGetStagedPackageOrigin = windows.NewLazySystemDLL("kernelbase.dll").NewProc("GetStagedPackageOrigin")

// packageRootDir is the OS package root as the deployment service records
// it, %ProgramFiles%\WindowsApps on a default install.
func packageRootDir() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx`, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	root, _, err := k.GetStringValue("PackageRoot")
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(root) {
		return "", errors.New("identity: the package root is not absolute")
	}
	return filepath.Clean(root), nil
}

// packageOriginTrusted reports the origin Windows records for an installed
// package full name: Inbox, Store or LineOfBusiness. A Windows without the
// call has no trusted origin. Any other failed read is an error.
func packageOriginTrusted(fullName string) (bool, error) {
	name, err := windows.UTF16PtrFromString(fullName)
	if err != nil {
		return false, nil
	}
	if procGetStagedPackageOrigin.Find() != nil {
		return false, nil
	}
	var origin uint32
	//unchecked: the return value is the status; GetLastError is not used
	r1, _, _ := syscall.SyscallN(procGetStagedPackageOrigin.Addr(), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&origin)))
	if r1 != 0 {
		return false, syscall.Errno(r1)
	}
	return trustedPackageOrigin(origin), nil
}
