//go:build darwin || linux

package fileid

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openDescriptors(t *testing.T) int {
	t.Helper()
	dir := "/proc/self/fd"
	if runtime.GOOS == "darwin" {
		dir = "/dev/fd"
	}
	// Readdirnames lists the names without stating each descriptor: macOS's
	// /dev/fd lstat can see a descriptor the runtime closes meanwhile.
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

// CAS-LOCAL-HANDLE: FromFile admits the descriptor's volume within the
// earlier of the caller's deadline and the volume deadline before it reads
// anything else, and LocalHandle of a described handle reads nothing.
func TestLocalHandleReadsTheDescriptorsVolume(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := openDescriptors(t)

	release := make(chan struct{})
	var statfsCalls, nameReads atomic.Int32
	previousStatfs, previousName := fstatfsVolume, descriptorName
	fstatfsVolume = func(fd int, st *unix.Statfs_t) error {
		statfsCalls.Add(1)
		<-release
		return previousStatfs(fd, st)
	}
	descriptorName = func(fd int) (string, error) {
		nameReads.Add(1)
		return previousName(fd)
	}
	restore := func() { fstatfsVolume, descriptorName = previousStatfs, previousName }
	defer restore()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := FromFile(ctx, f); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("FromFile with a 50 ms deadline on a stalled volume: %v, want the context's error", err)
	}
	if took := time.Since(began); took > localVolumeDeadline/2 {
		t.Errorf("FromFile took %v with a 50 ms deadline", took)
	}
	began = time.Now()
	if _, err := FromFile(context.Background(), f); !errors.Is(err, ErrNotLocalPath) {
		t.Fatalf("FromFile without a deadline on a stalled volume: %v, want ErrNotLocalPath", err)
	}
	if took := time.Since(began); took > 2*localVolumeDeadline {
		t.Errorf("FromFile took %v; the volume deadline is %v", took, localVolumeDeadline)
	}
	if nameReads.Load() != 0 {
		t.Errorf("the descriptor's name was read %d times before its volume answered", nameReads.Load())
	}
	close(release)
	// The released probes return at once; the test's own deadline bounds a stuck one.
	for outstandingProbes() != 0 {
		time.Sleep(time.Millisecond)
	}
	if now := openDescriptors(t); now != start {
		t.Errorf("open descriptors %d after the stalled probes returned, %d before", now, start)
	}

	h, err := FromFile(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if want, err := Resolve(context.Background(), Self, dir, Options{}); err != nil || !want.Equal(h.FileID()) {
		t.Fatalf("FromFile = %v, Open = %v (%v)", h.FileID(), want, err)
	}
	statfsCalls.Store(0)
	if err := LocalHandle(context.Background(), h); err != nil || statfsCalls.Load() != 0 {
		t.Fatalf("LocalHandle of a described handle: %v after %d fstatfs calls, want nil after none", err, statfsCalls.Load())
	}
	restore()

	// The recorded path is the descriptor's own (on macOS /private/var for
	// the temporary folder's /var).
	defer TreatVolumeAsNetwork(h.FileID().Path())()
	if err := LocalHandle(context.Background(), h); !errors.Is(err, ErrNotLocalPath) {
		t.Errorf("LocalHandle under a marked network folder: %v, want ErrNotLocalPath", err)
	}
	if _, err := FromFile(context.Background(), f); !errors.Is(err, ErrNotLocalPath) {
		t.Errorf("FromFile under a marked network folder: %v, want ErrNotLocalPath", err)
	}
	if _, err := Open(context.Background(), Self, dir, Options{}); !errors.Is(err, ErrNotLocalPath) {
		t.Errorf("Open under a marked network folder: %v, want ErrNotLocalPath", err)
	}
	if err := LocalHandle(context.Background(), Handle{}); !errors.Is(err, ErrNoFile) {
		t.Errorf("LocalHandle of a zero handle: %v", err)
	}
}
