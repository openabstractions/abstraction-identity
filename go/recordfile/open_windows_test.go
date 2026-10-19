package recordfile

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyLongRecordPath(t *testing.T) {
	name := strings.Repeat("record", 17)
	path := filepath.Join(t.TempDir(), name, name, name, "record.json")
	if want := `\\?\` + path; legacyPath(path) != want {
		t.Fatal("the legacy long-path form did not retain the record spelling")
	}
}
