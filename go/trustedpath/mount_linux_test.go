//go:build linux

package trustedpath

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Root ownership counts only on a mount that is not nosuid, since a FUSE or
// removable-media mount an ordinary user makes is nosuid and reports the
// owners its server or medium chooses.
func TestRootOwnershipCountsOnlyOffNosuidMounts(t *testing.T) {
	if os.Getuid() != 0 || !initialUserNamespace() {
		t.Skip("mounting a tmpfs needs the machine's root")
	}
	saved := walkRoot
	t.Cleanup(func() { walkRoot = saved })
	dir := t.TempDir()
	for _, mount := range []struct {
		name  string
		flags uintptr
		pass  bool
	}{{"suid", 0, true}, {"nosuid", unix.MS_NOSUID, false}} {
		folder := filepath.Join(dir, mount.name)
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount("oa-trustedpath", folder, "tmpfs", mount.flags|unix.MS_NODEV, "mode=0755"); err != nil {
			t.Skipf("tmpfs mount: %v", err)
		}
		t.Cleanup(func() { unix.Unmount(folder, unix.MNT_DETACH) })
		file := filepath.Join(folder, "helper")
		if err := os.WriteFile(file, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		walkRoot = folder
		if err := CheckFile(file, MachineOwners()); (err == nil) != mount.pass {
			t.Fatalf("%s mount: %v, want pass=%v", mount.name, err, mount.pass)
		}
	}
}
