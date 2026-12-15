package fileid

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestSamePathAnswersForFilesThatDoNotExistYet(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "new folder", "model.gguf")
	if same, err := SamePath(a, filepath.Join(dir, "new folder", ".", "model.gguf")); err != nil || !same {
		t.Fatalf("SamePath of two spellings of one pending path = %v, %v", same, err)
	}
	if same, err := SamePath(a, filepath.Join(dir, "new folder", "other.gguf")); err != nil || same {
		t.Fatalf("SamePath of two pending names = %v, %v", same, err)
	}
	if same, _ := SamePath("", ""); !same {
		t.Fatal("two empty names are one")
	}
	if same, _ := SamePath("", a); same {
		t.Fatal("an empty name matched a path")
	}
	if err := os.MkdirAll(filepath.Dir(a), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if same, err := SamePath(a, filepath.Join(dir, "new folder", "..", "new folder", "model.gguf")); err != nil || !same {
		t.Fatalf("SamePath of two spellings of one file = %v, %v", same, err)
	}
	if same, err := SamePath(a, filepath.Join(dir, "new folder", "model.gguf.part")); err != nil || same {
		t.Fatalf("SamePath of an existing and a pending file = %v, %v", same, err)
	}
	left, err := os.ReadDir(filepath.Dir(a))
	if err != nil || len(left) != 1 {
		t.Fatalf("asking left entries behind: %v %v", left, err)
	}
}

func TestSameNameKeepsHardLinksApart(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.exe")
	b := filepath.Join(dir, "b.exe")
	if err := os.WriteFile(a, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Skip("this volume makes no hard link:", err)
	}
	if same, err := SameFile(a, b); err != nil || !same {
		t.Fatalf("SameFile of two hard links = %v, %v", same, err)
	}
	if SameName(a, b) || NameKey(a) == NameKey(b) {
		t.Fatal("two hard links with different names are one stored name")
	}
	if !SameName(a, filepath.Join(dir, ".", "a.exe")) || NameKey(a) != NameKey(filepath.Join(dir, ".", "a.exe")) {
		t.Fatal("one name spelled twice is two stored names")
	}
	if SameName("", "") || SameName("a.exe", "a.exe") {
		t.Fatal("an empty or relative name matched")
	}
}

func BenchmarkSamePathProbe(b *testing.B) {
	dir := b.TempDir()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n := strconv.Itoa(i)
		foldsTogether(dir, "Kelvin"+n+".gguf", "kelvin"+n+".gguf")
	}
}
