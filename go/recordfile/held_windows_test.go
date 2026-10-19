package recordfile

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// scannerHold is how long the test's stand-in scanner keeps the record open.
// Replace waits it out under the test context, so its length bounds nothing.
const scannerHold = 100 * time.Millisecond

// A record replace passes an OA reader that shares delete at once, waits out
// a scanner that holds the record without delete sharing until the caller's
// deadline, and refuses at once for a caller without one.
func TestReplaceAroundReadersAndScanners(t *testing.T) {
	dir := t.TempDir()
	record := filepath.Join(dir, "record.json")
	stage := func(data string) string {
		staged := filepath.Join(dir, "record.json.part")
		if err := os.WriteFile(staged, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return staged
	}
	if err := os.WriteFile(record, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	reader, err := Open(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(context.Background(), stage("new"), record); err != nil {
		t.Fatalf("replace past a reader that shares delete: %v", err)
	}
	if old, err := io.ReadAll(reader); err != nil || string(old) != "old" {
		t.Fatalf("held reader read %q, %v; want the old record", old, err)
	}
	reader.Close()

	name, err := windows.UTF16PtrFromString(record)
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	staged := stage("newer")
	if err := Replace(context.Background(), staged, record); !heldByAnother(err) {
		t.Fatalf("replace without a deadline under a hold returned %v, want the refusal at once", err)
	}
	release := time.AfterFunc(scannerHold, func() { windows.CloseHandle(scanner) })
	defer release.Stop()
	// The test context ends the retries if the hold were never released.
	if err := Replace(t.Context(), staged, record); err != nil {
		t.Fatalf("replace after the scanner closed: %v", err)
	}
	if got, err := os.ReadFile(record); err != nil || string(got) != "newer" {
		t.Fatalf("record %q, %v; want newer", got, err)
	}
}
