//go:build windows

package identity

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// holdExclusively opens path with no sharing, as an updater writing it or a
// scanner reading it may, and returns the release.
func holdExclusively(t *testing.T, path string) func() {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { windows.CloseHandle(h) }) }
	t.Cleanup(release)
	return release
}

// An image another process holds for a moment is read once the hold ends,
// within the caller's time: the check sees no refusal.
func TestClassificationHeldBrieflyIsReadWithinTheCallersTime(t *testing.T) {
	path := markedImage(t, "held.exe")
	release := holdExclusively(t, path)
	saved := openHeldProgram
	refused := 0
	openHeldProgram = func(name string) (*os.File, error) {
		f, err := saved(name)
		if err != nil {
			refused++
			release()
		}
		return f, err
	}
	t.Cleanup(func() { openHeldProgram = saved })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := ReadClassification(ctx, path); err != nil || refused != 1 {
		t.Fatalf("a briefly held image: %v after %d refusals", err, refused)
	}
	if !ClassifyProgram(path, Code{}).RunsForeignCode {
		t.Fatal("the image read after the hold is not marked")
	}
}

// An image held until the caller's deadline answers ErrClassificationNotRead
// at that deadline, never a classification, and nothing is kept.
func TestClassificationHeldUntilTheDeadline(t *testing.T) {
	path := markedImage(t, "locked.exe")
	holdExclusively(t, path)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	err := ReadClassification(ctx, path)
	if !errors.Is(err, ErrClassificationNotRead) || ctx.Err() == nil {
		t.Fatalf("an image held past the deadline: %v, deadline passed %v", err, ctx.Err() != nil)
	}
	if _, read, err := imageMarkers(path); read || !errors.Is(err, ErrClassificationNotRead) {
		t.Fatal("a held image was read as kept")
	}
}
