package identity

import (
	"os"
	"testing"
)

// This process may be bound while the kernel marks its image deleted, pinned
// by device and inode; another process whose file was replaced is refused.
func TestOnlyThisProcessIsBoundWithAReplacedImage(t *testing.T) {
	self, err := readLinuxUnixImage(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	replaced := self
	replaced.deleted = true
	for _, row := range []struct {
		name  string
		pid   int
		image linuxUnixImage
		ok    bool
	}{
		{"this process, its file in place", os.Getpid(), self, true},
		{"this process, its file replaced", os.Getpid(), replaced, true},
		{"another process, its file replaced", os.Getppid(), replaced, false},
	} {
		if err := row.image.checkPathOf(row.pid); (err == nil) != row.ok {
			t.Errorf("%s: path check %v, want accepted %v", row.name, err, row.ok)
		}
	}
	if !sameImageOf(os.Getpid(), self, replaced) {
		t.Error("this process's image no longer matched once its file was replaced")
	}
	if sameImageOf(os.Getppid(), self, replaced) {
		t.Error("another process's replaced image matched its earlier capture")
	}
	moved := replaced
	moved.inode++
	if sameImageOf(os.Getpid(), self, moved) {
		t.Error("this process matched an image with another inode")
	}
}
