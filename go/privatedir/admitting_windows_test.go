//go:build windows

package privatedir

import (
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// MakeAdmitting admits exactly one AppContainer: the groups of every
// AppContainer and any other SID are refused, and the folder it makes gives
// the container no DELETE on the folder itself, only on what it holds
// (identity ID-D1, provider kit KIT-P7).
func TestMakeAdmittingAdmitsOneContainer(t *testing.T) {
	root := t.TempDir()
	for _, sid := range []string{"S-1-15-2-1", "S-1-15-2-2", "S-1-5-32-545", "S-1-15-3-1", "nonsense"} {
		if err := MakeAdmitting(filepath.Join(root, "refused"), sid); err == nil {
			t.Fatalf("%s was admitted", sid)
		}
	}
	const container = "S-1-15-2-1111111111-2222222222-3333333333-444444444-555555555-666666666-777777777"
	dir := filepath.Join(root, "launch")
	if err := MakeAdmitting(dir, container); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var folder, held bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() != container {
			continue
		}
		switch {
		case ace.Header.AceFlags == 0 && ace.Mask == 0x1201bf:
			folder = true
		case ace.Header.AceFlags == windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE|windows.INHERIT_ONLY_ACE && ace.Mask == 0x1301bf:
			held = true
		default:
			t.Fatalf("an unexpected entry for the container: flags %#x mask %#x", ace.Header.AceFlags, ace.Mask)
		}
	}
	if !folder || !held {
		t.Fatalf("the launch folder's entries for the container: folder %v, held %v (%s)", folder, held, sd)
	}
	if err := MakeAdmitting(dir, container); err == nil {
		t.Fatal("an existing folder was made again")
	}
}
