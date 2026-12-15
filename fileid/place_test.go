package fileid_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// TestPlaceKeyIsTheStoredKey proves Key and Text are the key and spelling
// stored today: Key equals NameKey for the path as given, through every
// entry, and a \\?\ drive spelling a record of an earlier version holds
// reads as today's key.
func TestPlaceKeyIsTheStoredKey(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "Program Name.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, p := range []string{exe, filepath.Join(dir, "not yet.exe"), filepath.Join(dir, "absent", "deeper.exe")} {
		placed, err := fileid.PlaceOf(ctx, p, fileid.PlaceOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if placed.Key() != fileid.NameKey(p) {
			t.Errorf("PlaceOf(%q).Key() = %q, NameKey = %q", p, placed.Key(), fileid.NameKey(p))
		}
		if stored := fileid.PlaceOfKey(p); stored.Key() != fileid.NameKey(p) || stored.Text() != placed.Text() {
			t.Errorf("PlaceOfKey(%q) = %q %q, PlaceOf = %q %q", p, stored.Key(), stored.Text(), placed.Key(), placed.Text())
		}
	}
	if runtime.GOOS == "windows" {
		if got, want := fileid.PlaceOfKey(`\\?\`+exe).Key(), fileid.NameKey(exe); got != want {
			t.Errorf("a \\\\?\\ record keys %q, today's key is %q", got, want)
		}
		if got, want := fileid.PlaceOfKey(strings.ToUpper(exe)).Key(), fileid.PlaceOfKey(exe).Key(); got != want {
			t.Errorf("a record in other letter case keys %q, want %q", got, want)
		}
	}
	h, err := fileid.Open(ctx, fileid.Self, exe, fileid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	held, err := fileid.PlaceOfHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	final, err := fileid.PlaceOfKey(exe).Final()
	if err != nil {
		t.Fatal(err)
	}
	if held.Key() != fileid.NameKey(final) {
		t.Errorf("PlaceOfHandle keys %q, the final path keys %q", held.Key(), fileid.NameKey(final))
	}
	if _, err := fileid.PlaceOfHandle(fileid.Handle{}); !errors.Is(err, fileid.ErrNoFile) {
		t.Errorf("PlaceOfHandle of no file = %v, want ErrNoFile", err)
	}
}

// TestPlaceHardLinksAreTwoKeysAndOneFile proves the two questions stay
// apart: two hard links of one file are two Keys, which rights decide by,
// and one file to Same and ID.
func TestPlaceHardLinksAreTwoKeysAndOneFile(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.exe"), filepath.Join(dir, "b.exe")
	if err := os.WriteFile(a, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Skipf("this volume makes no hard link: %v", err)
	}
	pa, pb := fileid.PlaceOfKey(a), fileid.PlaceOfKey(b)
	if pa.Key() == pb.Key() {
		t.Errorf("two hard links share the key %q", pa.Key())
	}
	same, err := pa.Same(pb)
	if err != nil || !same {
		t.Errorf("Same over two hard links = %v, %v; want one file", same, err)
	}
	ia, errA := pa.ID()
	ib, errB := pb.ID()
	if errA != nil || errB != nil || ia != ib {
		t.Errorf("ID of two hard links = %q %v, %q %v; want one identity", ia, errA, ib, errB)
	}
}

// TestPlaceOffTheVolume proves a path on a share is a name and nothing
// more: PlaceOf refuses it unless OffLocal admits it, every question that
// would open it answers ErrNotLocalPath, and Same compares Texts byte for
// byte without folding case.
func TestPlaceOffTheVolume(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a share is spelled by name only on Windows")
	}
	share := `\\192.0.2.1\share\Folder\a.exe`
	ctx := context.Background()
	if _, err := fileid.PlaceOf(ctx, share, fileid.PlaceOptions{}); !errors.Is(err, fileid.ErrNotLocalPath) {
		t.Fatalf("PlaceOf of a share without OffLocal = %v, want ErrNotLocalPath", err)
	}
	p, err := fileid.PlaceOf(ctx, share, fileid.PlaceOptions{OffLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	if p.Key() != fileid.NameKey(share) || !errors.Is(p.Local(), fileid.ErrNotLocalPath) {
		t.Errorf("share place: key %q (NameKey %q), local %v", p.Key(), fileid.NameKey(share), p.Local())
	}
	if _, err := p.ID(); !errors.Is(err, fileid.ErrNotLocalPath) {
		t.Errorf("ID of a share = %v, want ErrNotLocalPath", err)
	}
	if _, err := p.Final(); !errors.Is(err, fileid.ErrNotLocalPath) {
		t.Errorf("Final of a share = %v, want ErrNotLocalPath", err)
	}
	upper, err := fileid.PlaceOf(ctx, strings.ToUpper(share), fileid.PlaceOptions{OffLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	if same, err := p.Same(upper); same || !errors.Is(err, fileid.ErrNotLocalPath) {
		t.Errorf("Same over two letter cases of a share = %v, %v; want different with ErrNotLocalPath", same, err)
	}
	if same, err := p.Same(p); !same || err != nil {
		t.Errorf("Same of a share with itself = %v, %v; want same", same, err)
	}
	if got, err := fileid.SamePath(share, strings.ToUpper(share)); !got || !errors.Is(err, fileid.ErrNotLocalPath) {
		t.Errorf("SamePath keeps its name answer off the volume: %v, %v", got, err)
	}
}

// TestPlaceRelBelowAFolderNotYetMade proves Rel answers for a folder still
// to be created by spelling alone, and In by file identity for one that
// exists.
func TestPlaceRelBelowAFolderNotYetMade(t *testing.T) {
	dir := t.TempDir()
	folder := filepath.Join(dir, "later")
	inner := filepath.Join(folder, "sub", "x.exe")
	rel, in, err := fileid.PlaceOfKey(inner).Rel(fileid.PlaceOfKey(folder))
	if err != nil || !in || rel != filepath.Join("sub", "x.exe") {
		t.Errorf("Rel below a folder not yet made = %q %v %v", rel, in, err)
	}
	in, err = fileid.PlaceOfKey(filepath.Join(dir, "x.exe")).In(fileid.PlaceOfKey(dir))
	if err != nil || !in {
		t.Errorf("In of an existing folder = %v, %v", in, err)
	}
	in, err = fileid.PlaceOfKey(dir).In(fileid.PlaceOfKey(filepath.Join(dir, "x.exe")))
	if err == nil && in {
		t.Errorf("a folder lies inside a name below it")
	}
}

// TestPlaceKeepsEveryBoxSubjectAsWritten proves a box subject is a name:
// every form, valid or not, has its own spelling as Text and Key, and one
// box equals only its own spelling.
func TestPlaceKeepsEveryBoxSubjectAsWritten(t *testing.T) {
	forms := []string{
		"box:app", "box:app-2/0123456789abcdef", "box:app/0123456789ABCDEF", "box:App/0123456789abcdef",
		"box:app/0123456789abcdef/extra", `box:app\0123456789abcdef`, "box:app/", "box:", "box:app/0123456789abcdef.",
	}
	for _, s := range forms {
		p := fileid.PlaceOfKey(s)
		if p.Text() != s || p.Key() != s {
			t.Errorf("box subject %q: Text %q, Key %q; want it as written", s, p.Text(), p.Key())
		}
		if got, want := fileid.SameName(s, s), fileid.ValidOneBoxSubject(s); got != want {
			t.Errorf("SameName(%q, itself) = %v, want %v (one valid box equals its own spelling)", s, got, want)
		}
		for _, o := range forms {
			if o != s && fileid.SameName(s, o) {
				t.Errorf("SameName(%q, %q) = true; two box spellings are two names", s, o)
			}
		}
	}
}
