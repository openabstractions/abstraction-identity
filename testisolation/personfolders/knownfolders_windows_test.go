//go:build windows

package personfolders

import (
	"os"
	"path/filepath"
	"testing"
)

// A known folder looked up first inside one test's short-lived profile
// answers with the process's stand-in once that profile is gone.
func TestAKnownFolderOutlivesAShortLivedProfile(t *testing.T) {
	localAppData := knownFolderIDs[0]
	t.Run("short-lived", func(t *testing.T) {
		if err := Under(t.TempDir(), t.Setenv); err != nil {
			t.Fatal(err)
		}
		if _, err := knownFolder(localAppData); err != nil {
			t.Fatal(err)
		}
	})
	got, err := knownFolder(localAppData)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(made, "AppData", "Local"); !inside(got, made) {
		t.Fatalf("LocalAppData is %s, want %s", got, want)
	}
	if _, err := os.Stat(got); err != nil {
		t.Fatalf("LocalAppData: %v", err)
	}
}
