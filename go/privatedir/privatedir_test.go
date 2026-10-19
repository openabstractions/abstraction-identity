package privatedir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// INF-EL2, INF-MS7: Ensure makes an absent folder private, accepts it again,
// and refuses a relative path, a folder open beyond the account, a file and
// a link; Make refuses an existing path.
func TestEnsure(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "parent", "private")
	for range 2 {
		if err := Ensure(dir); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
	}
	if err := Make(dir); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Make over an existing folder: %v", err)
	}
	if err := Ensure("relative"); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("a relative path: %v", err)
	}
	wide := filepath.Join(base, "wide")
	if err := os.Mkdir(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(wide); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("a folder open beyond the account: %v", err)
	}
	// ID-D1: Tighten gives an existing folder of this account the private
	// descriptor, which CheckDir then accepts.
	if err := Tighten(wide); err != nil {
		t.Fatalf("Tighten: %v", err)
	}
	if err := CheckDir(wide); err != nil {
		t.Fatalf("a tightened folder: %v", err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(file); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("a file: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("this account cannot make a link here: %v", err)
	}
	if err := Ensure(link); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("a link to a private folder: %v", err)
	}
}

func TestCheckHeldDirMatchesCheckDir(t *testing.T) {
	base := t.TempDir()
	private := filepath.Join(base, "private")
	if err := Make(private); err != nil {
		t.Fatal(err)
	}
	ordinary := filepath.Join(base, "ordinary")
	if err := os.Mkdir(ordinary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ordinary, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{private, ordinary, file} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			pathErr, heldErr := CheckDir(path), CheckHeldDir(f)
			if path == private {
				if pathErr != nil || heldErr != nil {
					t.Fatalf("private directory: path %v, held %v", pathErr, heldErr)
				}
			} else if !errors.Is(pathErr, ErrNotPrivate) || !errors.Is(heldErr, ErrNotPrivate) {
				t.Fatalf("ordinary entry: path %v, held %v", pathErr, heldErr)
			}
		})
	}
	if err := CheckHeldDir(nil); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("no held directory: %v", err)
	}
}

func TestCheckFileOrdinaryAndSingleName(t *testing.T) {
	root := filepath.Join(physicalTempDir(t), "private")
	if err := Ensure(root); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "key")
	if err := os.WriteFile(file, []byte("owned fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(file); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(root); err == nil {
		t.Fatal("directory accepted as file")
	}
	if err := os.Link(file, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(file); err == nil {
		t.Fatal("multi-name file accepted")
	}
}
