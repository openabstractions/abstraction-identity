package identity

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// markedImage writes a program image carrying Electron's fuse wire with
// RunAsNode on, and returns its path.
func markedImage(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	data := append([]byte("image of "+name+" "), electronSentinel...)
	data = append(data, 1, 9, '1', '1', '0', '0', '1', '1', '0', '0', '1')
	if err := os.WriteFile(path, data, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// countScans counts the marker scans until t ends, and fails the first
// fail of them as a read error.
func countScans(t *testing.T, fail int) *atomic.Int32 {
	t.Helper()
	saved := imageMarkerScan
	scans := &atomic.Int32{}
	imageMarkerScan = func(r io.ReaderAt, size int64) (string, error) {
		if int(scans.Add(1)) <= fail {
			return "", errors.New("read: the process cannot access the file because another process has locked a portion of the file")
		}
		return saved(r, size)
	}
	t.Cleanup(func() { imageMarkerScan = saved })
	return scans
}

// A reading that fails is no classification and is not kept: the check
// answers ErrClassificationNotRead, and the next check reads the image and
// classifies it as what it is.
func TestClassificationUnreadableThenReadable(t *testing.T) {
	path := markedImage(t, "unread.exe")
	scans := countScans(t, 1)
	if err := ReadClassification(t.Context(), path); !errors.Is(err, ErrClassificationNotRead) {
		t.Fatalf("a reading that failed: %v", err)
	}
	if _, read, _ := imageMarkers(path); !read || scans.Load() != 2 {
		t.Fatalf("the failed reading was kept: %d scans", scans.Load())
	}
	if err := ReadClassification(t.Context(), path); err != nil || !ClassifyProgram(path, Code{}).RunsForeignCode {
		t.Fatalf("the next check: %v", err)
	}
}

// A reading is kept per unchanged file: later readings and classifications
// of it scan nothing, and a changed file is read again. A missing file is no
// evidence and reads at once.
func TestClassificationReadingIsKept(t *testing.T) {
	path := markedImage(t, "kept.exe")
	scans := countScans(t, 0)
	for range 3 {
		if err := ReadClassification(t.Context(), path); err != nil {
			t.Fatal(err)
		}
		if !ClassifyProgram(path, Code{}).RunsForeignCode {
			t.Fatal("the kept reading is not marked")
		}
	}
	if scans.Load() != 1 {
		t.Fatalf("an unchanged image was scanned %d times", scans.Load())
	}
	if err := os.WriteFile(path, []byte("a plain image of a later version"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ReadClassification(t.Context(), path); err != nil || scans.Load() != 2 || ClassifyProgram(path, Code{}).RunsForeignCode {
		t.Fatalf("the changed image: %v, %d scans", err, scans.Load())
	}
	if err := ReadClassification(t.Context(), filepath.Join(t.TempDir(), "missing.exe")); err != nil {
		t.Fatalf("a missing file: %v", err)
	}
}

// A scan that does not finish within the caller's time holds that caller
// and goes on: the next check finds its result without a second scan.
func TestClassificationScanGoesOnPastTheDeadline(t *testing.T) {
	path := markedImage(t, "slow.exe")
	saved := imageMarkerScan
	release := make(chan struct{})
	scans := &atomic.Int32{}
	imageMarkerScan = func(r io.ReaderAt, size int64) (string, error) {
		scans.Add(1)
		<-release
		return saved(r, size)
	}
	t.Cleanup(func() { imageMarkerScan = saved })
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := ReadClassification(ctx, path); !errors.Is(err, ErrClassificationNotRead) {
		t.Fatalf("a scan past the caller's deadline: %v", err)
	}
	if err := KeptClassification(path); !errors.Is(err, ErrClassificationNotRead) {
		t.Fatalf("a running scan read as kept: %v", err)
	}
	close(release)
	next, cancelNext := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancelNext()
	if err := ReadClassification(next, path); err != nil || scans.Load() != 1 {
		t.Fatalf("the next check: %v after %d scans", err, scans.Load())
	}
	if err := KeptClassification(path); err != nil || !ClassifyProgram(path, Code{}).RunsForeignCode || scans.Load() != 1 {
		t.Fatalf("the kept result: %v after %d scans", err, scans.Load())
	}
}

// zeroImage is an image of size bytes, all zero but for tail at its end.
type zeroImage struct {
	size int64
	tail []byte
}

func (z zeroImage) ReadAt(p []byte, off int64) (int, error) {
	if off >= z.size {
		return 0, io.EOF
	}
	n := len(p)
	if rest := z.size - off; int64(n) > rest {
		n = int(rest)
	}
	clear(p[:n])
	if start := z.size - int64(len(z.tail)); off+int64(n) > start {
		from := max(start, off)
		copy(p[from-off:n], z.tail[from-start:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// An image of any size is scanned to its end: a marker past the first
// 2 GiB is found.
func TestImageForeignCodeReadsAnImageOfAnySize(t *testing.T) {
	tail := append(append([]byte{}, electronSentinel...), 1, 9, '1', '1', '0', '0', '1', '1', '0', '0', '1')
	image := zeroImage{size: 2<<30 + 1<<20, tail: tail}
	evidence, err := ImageForeignCode(image, image.size)
	if err != nil || evidence != ForeignCodeElectronRunAsNode {
		t.Fatalf("a marker past 2 GiB: %q %v", evidence, err)
	}
}

// An updater replaces the program while its scan runs: the scan's handle
// lets its renames through, the scan of the replaced bytes ends, and the
// check reads the new file and classifies it as what it is.
func TestClassificationScanYieldsToAnUpdatersReplace(t *testing.T) {
	path := markedImage(t, "app.exe")
	next := path + ".new"
	if err := os.WriteFile(next, []byte("a plain image of the next version, longer than the first"), 0o700); err != nil {
		t.Fatal(err)
	}
	saved := imageMarkerScan
	started, release := make(chan struct{}), make(chan struct{})
	scans := &atomic.Int32{}
	imageMarkerScan = func(r io.ReaderAt, size int64) (string, error) {
		if scans.Add(1) == 1 {
			close(started)
			<-release
		}
		return saved(r, size)
	}
	t.Cleanup(func() { imageMarkerScan = saved })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ReadClassification(ctx, path) }()
	<-started
	// The updater moves the running version aside and puts the next one in
	// its place.
	for _, step := range [][2]string{{path, path + ".old"}, {next, path}} {
		if err := os.Rename(step[0], step[1]); err != nil {
			close(release)
			t.Fatalf("the updater's rename was refused while the scan ran: %v", err)
		}
	}
	close(release)
	if err := <-done; err != nil || scans.Load() != 2 {
		t.Fatalf("after the replace: %v, %d scans", err, scans.Load())
	}
	if ClassifyProgram(path, Code{}).RunsForeignCode || scans.Load() != 2 {
		t.Fatalf("the new file read as the replaced one's result, %d scans", scans.Load())
	}
}
