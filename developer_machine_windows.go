package identity

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// ErrDeveloperModeOff is a developer-machine admission refused because
// Windows Developer Mode is off.
var ErrDeveloperModeOff = errors.New("Windows Developer Mode is off; development builds start only with Developer Mode on")

// StatusDeveloperMachine is Code.Status for an intact development signature
// under an untrusted root that DeveloperMachine admitted. Such an image reads
// as unsigned: its certificate names no publisher.
const StatusDeveloperMachine = "development signature on a developer machine, read as unsigned"

// developerMode and machineOwnedFile are the machine facts the
// developer-machine rule reads. Tests replace them.
var (
	developerMode    = windowsDeveloperMode
	machineOwnedFile = func(path string) error {
		return trustedpath.CheckExecutable(path, trustedpath.MachineOwners())
	}
)

// DeveloperMachine reports nil when the held image at file may be read as an
// unsigned image although it carries an intact development signature whose
// root this machine does not trust: Windows Developer Mode is on, the file's
// final path, read from the handle, lies inside OA's per-machine install
// folder, and that file and every folder above it are owned and changed only
// by SYSTEM, Administrators and TrustedInstaller.
func DeveloperMachine(file windows.Handle) error {
	if !developerMode() {
		return ErrDeveloperModeOff
	}
	return InstallFolderImage(file)
}

// InstallFolderImage reports nil when the held image at file lies inside OA's
// per-machine install folder, by the final path read from the handle and that
// path's file identity, and that file and every folder above it are owned and
// changed only by SYSTEM, Administrators and TrustedInstaller. It is
// DeveloperMachine without the Developer Mode switch: the check a declaring
// image passes before an unsigned runtime trusts its declaration.
func InstallFolderImage(file windows.Handle) error {
	path, err := handlePath(file)
	if err != nil {
		return err
	}
	folder := installFolder()
	if folder == "" || !insideFolder(path, folder) {
		return errors.New("it lies outside OpenAbstractions' install folder; development builds start only from there")
	}
	if err := machineOwnedFile(path); err != nil {
		return errors.New("it sits in a folder other users can change (" + err.Error() + "); development builds start only from an administrator-owned folder")
	}
	return nil
}

func insideFolder(path, folder string) bool {
	inside, err := Within(path, folder)
	return err == nil && inside
}

func handlePath(file windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(file, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
		}
		buf = make([]uint16, n)
	}
}

// windowsDeveloperMode reads the machine's Developer Mode switch.
func windowsDeveloperMode() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("AllowDevelopmentWithoutDevLicense")
	return err == nil && value == 1
}

// DeveloperModeOn reports the machine's Windows Developer Mode switch, the
// switch the developer-machine rule reads.
func DeveloperModeOn() bool { return developerMode() }
