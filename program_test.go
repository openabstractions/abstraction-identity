package identity

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The OS may spell TEMP through a DOS alias. Derive expected subjects from
// the resolved existing parent, independently of the subject normalizer.
func subjectProgramDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSubjectProgramComparisonPreservesIdentityBoundaries(t *testing.T) {
	one := filepath.Join(subjectProgramDir(t), "one.exe")
	two := filepath.Join(subjectProgramDir(t), "one.exe")
	if !SameSubjectProgram(one, one) || SameSubjectProgram(one, two) {
		t.Fatal("path comparison lost file identity")
	}
	unclean := filepath.Dir(one) + string(os.PathSeparator) + "child" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(one)
	if got := NormalizeSubjectProgram(unclean); got != one || !SameSubjectProgram(unclean, one) {
		t.Fatalf("cleaned subject %q did not match %q", got, one)
	}
	if runtime.GOOS != "windows" && SameSubjectProgram(strings.ToUpper(one), one) {
		t.Fatal("non-Windows subject comparison folded case")
	}
	const packageProgram = "msix:Claude_pzs8sxrjxfjjc"
	if got := NormalizeSubjectProgram(packageProgram); got != packageProgram || !SameSubjectProgram(packageProgram, packageProgram) {
		t.Fatalf("package identity was changed or refused: %q", got)
	}
	for _, bad := range []string{"", "relative.exe", "msix:bad", one + "\n", one + "\x00"} {
		if SameSubjectProgram(bad, bad) || SameSubjectProgram(bad, one) {
			t.Fatalf("invalid subject %q matched", bad)
		}
	}
}

// A package full name yields its family, which survives a version change; a
// malformed name yields nothing.
func TestPackageFamilyIgnoresVersionAndArchitecture(t *testing.T) {
	for _, full := range []string{"Claude_2.110.0.0_x64__pzs8sxrjxfjjc", "Claude_2.111.3.0_arm64__pzs8sxrjxfjjc"} {
		if family, ok := PackageFamily(full); !ok || family != "Claude_pzs8sxrjxfjjc" {
			t.Fatalf("%s: %q %v", full, family, ok)
		}
	}
	for _, bad := range []string{"", "Claude", "Claude_pzs8sxrjxfjjc", "Cl_1_x64__pzs8sxrjxfjjc", "Claude_1_x64__PZS8SXRJXFJJC"} {
		if family, ok := PackageFamily(bad); ok {
			t.Fatalf("%q read as family %q", bad, family)
		}
	}
}

// A program in the installed folder of the package its process carries is
// named by its family. An image elsewhere, run with the package's identity,
// keeps its path. The path must meet the path proof.
func TestSubjectProgramPrefersASignedPackageFamily(t *testing.T) {
	installed := subjectProgramDir(t)
	image := filepath.Join(installed, "app", "app.exe")
	// The package address needs the image read: it shows no foreign code.
	if err := os.MkdirAll(filepath.Dir(image), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image, []byte("an app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved, savedRooted, savedSigned := packageInstallPath, packageRooted, packageSigned
	defer func() { packageInstallPath, packageRooted, packageSigned = saved, savedRooted, savedSigned }()
	packageRooted = func(string) (bool, error) { return true, nil }
	packageSigned = func(string) (bool, error) { return true, nil }
	packageInstallPath = func(full string) (string, error) {
		if full != "Claude_2.110.0.0_x64__pzs8sxrjxfjjc" {
			t.Fatalf("install path asked for %q", full)
		}
		return installed, nil
	}
	peer := &Peer{
		Path:    attr("path", image+string(filepath.Separator), ProofBound, "fixture"),
		Package: attr("package", "Claude_2.110.0.0_x64__pzs8sxrjxfjjc", ProofSigned, "fixture"),
	}
	got, err := SubjectProgram(peer, ProofBound)
	if err != nil || got != "msix:Claude_pzs8sxrjxfjjc" || !ValidSubjectProgram(got) {
		t.Fatalf("subject %q %v", got, err)
	}
	elsewhere := filepath.Join(subjectProgramDir(t), "tool.exe")
	peer.Path = attr("path", elsewhere, ProofBound, "fixture")
	if got, err := SubjectProgram(peer, ProofBound); err != nil || got != elsewhere {
		t.Fatalf("an image outside the package folder named %q %v", got, err)
	}
	peer.Path = attr("path", installed+"-sibling"+string(filepath.Separator)+"app.exe", ProofBound, "fixture")
	if got, _ := SubjectProgram(peer, ProofBound); got == "msix:Claude_pzs8sxrjxfjjc" {
		t.Fatal("a sibling folder sharing the package folder's prefix named the package")
	}
	peer.Path = attr("path", image, ProofBound, "fixture")
	peer.Package = unknown[string]("package", "an ordinary executable")
	if got, err := SubjectProgram(peer, ProofBound); err != nil || got != image {
		t.Fatalf("a process without the package identity, in a folder not named as its package, named %q %v", got, err)
	}
	if _, err := SubjectProgram(peer, ProofSigned); err == nil {
		t.Fatal("a path below the required proof named a subject")
	}
	for _, bad := range []string{"", "relative.exe", "msix:", "msix:Claude", "msix:../x_pzs8sxrjxfjjc", image + "\n"} {
		if ValidSubjectProgram(bad) {
			t.Fatalf("%q validated", bad)
		}
	}
}
