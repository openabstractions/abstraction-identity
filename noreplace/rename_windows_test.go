//go:build windows

package noreplace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRenameNewLongWindowsPaths(t *testing.T) {
	parent := filepath.Join(t.TempDir(), strings.Repeat("a", 120), strings.Repeat("b", 120))
	from, to := filepath.Join(parent, "stage"), filepath.Join(parent, "published")
	if len(to) <= 260 {
		t.Fatal("the fixture does not exercise a long path")
	}
	if err := os.MkdirAll(from, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "contents.txt"), []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNew(from, to); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(from, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "contents.txt"), []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	var pathErr *fs.PathError
	if err := RenameNew(from, to); !errors.As(err, &pathErr) || pathErr.Path != to {
		t.Fatalf("an occupied target did not preserve the original path in its refusal: %v", err)
	}
	for dir, want := range map[string]string{from: "second", to: "first"} {
		if data, err := os.ReadFile(filepath.Join(dir, "contents.txt")); err != nil || string(data) != want {
			t.Fatalf("the refused move changed a folder: %q, %v", data, err)
		}
	}
}

func TestRenameNewBetweenShortAndLongWindowsPaths(t *testing.T) {
	for _, direction := range []string{"short to long", "long to short"} {
		t.Run(direction, func(t *testing.T) {
			short := t.TempDir()
			if len(filepath.Join(short, "published-folder")) >= 248 {
				t.Skip("the temporary root does not supply a short Windows path")
			}
			long := filepath.Join(short, strings.Repeat("a", 120), strings.Repeat("b", 120))
			if err := os.MkdirAll(long, 0o700); err != nil {
				t.Fatal(err)
			}
			fromDir, toDir := short, long
			if direction == "long to short" {
				fromDir, toDir = long, short
			}
			from, to := filepath.Join(fromDir, "stage"), filepath.Join(toDir, "published")
			if err := os.WriteFile(from, []byte("first"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := RenameNew(from, to); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(from, []byte("second"), 0o600); err != nil {
				t.Fatal(err)
			}
			folder := to + "-folder"
			if err := os.Mkdir(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, occupied := range []string{to, folder} {
				var pathErr *fs.PathError
				if err := RenameNew(from, occupied); !errors.As(err, &pathErr) || pathErr.Path != occupied {
					t.Fatalf("the refused move lost the original destination: %v", err)
				}
			}
			for path, want := range map[string]string{from: "second", to: "first"} {
				if data, err := os.ReadFile(path); err != nil || string(data) != want {
					t.Fatalf("an occupied move changed the file: %q, %v", data, err)
				}
			}
			if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
				t.Fatalf("an occupied move changed the empty folder: %v, %v", entries, err)
			}
		})
	}
}

func TestRenameNewPreservesOrdinaryWindowsPathNormalization(t *testing.T) {
	for name, suffix := range map[string]string{
		"dot":            `\.\published`,
		"dot dot":        `\unused\..\published`,
		"trailing dot":   `\published.`,
		"trailing space": `\published `,
	} {
		t.Run(name, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), strings.Repeat("a", 120), strings.Repeat("b", 120))
			if err := os.MkdirAll(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			from, to, actual := filepath.Join(parent, "stage"), parent+suffix, filepath.Join(parent, "published")
			if err := os.WriteFile(from, []byte("first"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := RenameNew(from, to); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(from, []byte("second"), 0o600); err != nil {
				t.Fatal(err)
			}
			var pathErr *fs.PathError
			if err := RenameNew(from, to); !errors.Is(err, fs.ErrExist) || !errors.As(err, &pathErr) || pathErr.Path != to {
				t.Fatalf("the refusal did not retain the caller's spelling: %v", err)
			}
			for path, want := range map[string]string{from: "second", actual: "first"} {
				if data, err := os.ReadFile(path); err != nil || string(data) != want {
					t.Fatalf("the normalized move changed the wrong file: %q, %v", data, err)
				}
			}
		})
	}
}

func TestWindowsNameUsesOrdinaryAndLiteralSpellings(t *testing.T) {
	root := t.TempDir()
	for _, ordinary := range []string{
		"relative\\folder\\..\\published",
		root + "\\published. ",
		root + "\\parent.\\published",
		root + "/parent/./unused/../published",
		"\\\\server\\share\\parent\\..\\published",
	} {
		abs, err := filepath.Abs(ordinary)
		if err != nil {
			t.Fatal(err)
		}
		want := "\\\\?\\" + abs
		if rest, ok := strings.CutPrefix(abs, "\\\\"); ok {
			want = "\\\\?\\UNC\\" + rest
		}
		name, err := windowsName(ordinary)
		if err != nil || windows.UTF16PtrToString(name) != want {
			t.Fatalf("ordinary path %q differs from Win32 spelling %q: %v", ordinary, want, err)
		}
	}
	t.Run("current drive", func(t *testing.T) {
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		drive := filepath.VolumeName(cwd)
		if len(drive) != 2 || drive[1] != ':' {
			t.Skip("the test process has no current Windows drive")
		}
		target := filepath.Join(root, "published")
		relative, err := filepath.Rel(cwd, target)
		if err != nil {
			t.Skipf("cannot express the temporary name on the current drive: %v", err)
		}
		rootRelative := target[len(drive):]
		for _, test := range []struct {
			name, spelling, absolute string
		}{
			{"drive relative", drive + relative, filepath.Join(cwd, relative)},
			{"root relative", rootRelative, drive + rootRelative},
		} {
			t.Run(test.name, func(t *testing.T) {
				abs, err := filepath.Abs(test.spelling)
				if err != nil || abs != test.absolute {
					t.Fatalf("Abs(%q) = %q, %v, want %q", test.spelling, abs, err, test.absolute)
				}
				name, err := windowsName(test.spelling)
				want := "\\\\?\\" + test.absolute
				if err != nil || windows.UTF16PtrToString(name) != want {
					t.Fatalf("ordinary path %q differs from Win32 spelling %q: %v", test.spelling, want, err)
				}
			})
		}
	})
	for _, literal := range []string{
		"\\\\?\\C:\\parent.\\published ",
		"\\\\?\\UNC\\server\\share\\parent \\published.",
		"\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\published ",
	} {
		name, err := windowsName(literal)
		if err != nil || windows.UTF16PtrToString(name) != literal {
			t.Fatalf("literal path %q changed: %v", literal, err)
		}
	}
	for _, invalid := range []string{"", "\\\\.\\NUL", root + "\\invalid?name", root + "\\invalid\x00name"} {
		if _, err := windowsName(invalid); err == nil {
			t.Fatalf("invalid path %q was admitted", invalid)
		}
	}
}

func TestRenameNewReportsTheInvalidWindowsSpelling(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	if err := os.WriteFile(stage, []byte("complete"), 0o600); err != nil {
		t.Fatal(err)
	}
	invalid := dir + "\\invalid?name"
	for _, names := range [][2]string{{invalid, stage}, {stage, invalid}} {
		var pathErr *fs.PathError
		err := RenameNew(names[0], names[1])
		if !errors.Is(err, windows.ERROR_INVALID_NAME) || !errors.As(err, &pathErr) || pathErr.Path != invalid {
			t.Fatalf("the refusal lost the original spelling %q: %v", invalid, err)
		}
	}
	if data, err := os.ReadFile(stage); err != nil || string(data) != "complete" {
		t.Fatalf("the invalid move changed the staged file: %q, %v", data, err)
	}
}

func TestRenameNewLeavesAWindowsHeldFileInPlace(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "held"), filepath.Join(dir, "published")
	if err := os.WriteFile(from, []byte("held contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windowsName(from)
	if err != nil {
		t.Fatal(err)
	}
	held, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := windows.CloseHandle(held); err != nil {
			t.Error(err)
		}
	})
	if err := RenameNew(from, to); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("the held file returned %v, want the Windows sharing violation", err)
	}
	if _, err := os.Lstat(to); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the new name appeared during the refused move: %v", err)
	}
	if data, err := os.ReadFile(from); err != nil || string(data) != "held contents" {
		t.Fatalf("the held file changed: %q, %v", data, err)
	}
}
