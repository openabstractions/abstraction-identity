package fileid

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// CAS-LOCAL-HANDLE: LocalHandle reads the device under a handle, so a handle
// on a share is refused however it was reached.
func TestLocalHandleReadsTheDescriptorsVolume(t *testing.T) {
	dir := t.TempDir()
	local, err := Open(context.Background(), Self, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if err := LocalHandle(context.Background(), local); err != nil {
		t.Fatalf("LocalHandle of a local folder: %v", err)
	}
	share := `\localhost\` + dir[:1] + `$` + dir[2:]
	link := filepath.Join(t.TempDir(), "to-share")
	spellings := []string{share}
	if err := os.Symlink(share, link); err == nil {
		spellings = append(spellings, link)
	} else {
		t.Logf("no folder link to the share: %v", err)
	}
	for _, p := range spellings {
		f, err := os.Open(p)
		if err != nil {
			t.Skipf("open %s: %v", p, err)
		}
		h := Handle{f: f, id: FileID{key: "share", path: p, dir: true}}
		if err := LocalHandle(context.Background(), h); !errors.Is(err, ErrNotLocalPath) {
			t.Errorf("LocalHandle of %s: %v, want ErrNotLocalPath", p, err)
		}
		f.Close()
	}
	if err := LocalHandle(context.Background(), Handle{}); !errors.Is(err, ErrNoFile) {
		t.Errorf("LocalHandle of a zero handle: %v", err)
	}
}
