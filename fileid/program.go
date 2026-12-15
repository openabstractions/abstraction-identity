package fileid

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// PackagedProgramPrefix begins the subject program of a caller with MSIX
// package identity: msix:<package family name>.
const PackagedProgramPrefix = "msix:"

// A package family name is <Name>_<PublisherId>: a 3-50 character package name
// of letters, digits, '.' and '-', and the 13-character publisher id Windows
// derives from the signing certificate.
var packageFamily = regexp.MustCompile(`^[A-Za-z0-9.-]{3,50}_[a-z0-9]{13}$`)

// PackageFamily returns the family name of an MSIX package full name,
// <Name>_<Version>_<Architecture>_<ResourceId>_<PublisherId>, where ResourceId
// may be empty.
func PackageFamily(fullName string) (string, bool) {
	parts := strings.Split(fullName, "_")
	if len(parts) != 5 {
		return "", false
	}
	family := parts[0] + "_" + parts[4]
	return family, packageFamily.MatchString(family)
}

// canonicalProgramPath resolves a platform-specific alternate spelling of an
// existing path to the one spelling the OS reports for it. Every platform
// starts with the identity function here; win32_windows.go replaces it with
// one that expands a Windows short DOS 8.3 name, and program_darwin.go with
// one that spells the fixed /var, /tmp and /etc links in their /private form.
var canonicalProgramPath = func(path string) string { return path }

// aliasSpelling is the part of canonicalProgramPath that reads no filesystem:
// program_darwin.go spells the fixed /var, /tmp and /etc links in their
// /private form. Every other platform keeps the spelling.
var aliasSpelling = func(path string) string { return path }

// SamePathName reports whether a and b are one name for a file that may not
// exist, under the rule the platform's file system compares names by: on
// Windows ordinal comparison ignoring case through the system uppercase table
// (CompareStringOrdinal with bIgnoreCase), the rule NTFS applies; elsewhere
// the bytes must be equal. Unicode case folding is looser (it folds KELVIN
// SIGN to k and LONG S to s, which NTFS keeps apart) and decides no name here.
//
// It answers a name question, never "same file": SameFile and Within answer
// that by file identity, which also sees a junction and an 8.3 alias. It has
// exactly these uses:
//   - a rights rule naming a program not yet installed, matched after
//     CanonicalProgramPath (SameSubjectProgram uses SameFile when both exist);
//   - a collision check before placement, when two names are about to become
//     files and cannot be created exclusively instead;
//   - a fixed or pinned file name, such as lemond.exe or a pin's program.
func SamePathName(a, b string) bool { return samePathName(a, b) }

// PathNameWithin reports whether the name path lies below the name folder,
// comparing folder's components with path's first components as SamePathName
// compares names, for the same uses as SamePathName: a path that may not
// exist yet. The platform's separators separate components, as in
// pathComponents: a backslash is part of a name outside Windows. An existing
// file's containment is Within's.
func PathNameWithin(path, folder string) bool {
	split := func(p string) []string {
		return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == os.PathSeparator })
	}
	ps, fs := split(path), split(folder)
	if len(fs) == 0 || len(ps) <= len(fs) {
		return false
	}
	return SamePathName(strings.Join(ps[:len(fs)], "/"), strings.Join(fs, "/"))
}

// PathNameKey keys a set of names for files that may not exist, for the
// collision checks before placement SamePathName serves: two names have one
// key exactly when SamePathName reports them one name. A set of existing
// files keys by FileKey.
func PathNameKey(p string) string { return pathNameKey(p) }

var samePathName = func(a, b string) bool { return a == b }

var pathNameKey = func(p string) string { return p }

// shortNameComponent matches a path component spelled like a Windows short
// (8.3) alias: one to six characters, a tilde and digits, and an optional
// extension of one to three characters, such as PROGRA~1 or SUBJEC~2.EXE.
var shortNameComponent = regexp.MustCompile(`^[^~.\\/]{1,6}~[0-9]{1,6}(\.[^.\\/]{1,3})?$`)

func pathComponents(path string) []string {
	return strings.FieldsFunc(path[len(filepath.VolumeName(path)):], func(r rune) bool { return r == '/' || r == os.PathSeparator })
}

// HasShortNameComponent reports, from the spelling alone, whether a component
// of path is shaped like a Windows short (8.3) alias. It reads no filesystem.
// A long name can have that shape too, so true means only that the spelling
// may read differently once resolved.
func HasShortNameComponent(path string) bool {
	if strings.HasPrefix(path, PackagedProgramPrefix) {
		return false
	}
	for _, part := range pathComponents(path) {
		if shortNameComponent.MatchString(part) {
			return true
		}
	}
	return false
}

// UnresolvedShortName reports whether the canonical spelling of path still
// holds a component shaped like a short (8.3) alias that names no existing
// file or folder. A store refuses to write such a spelling: once a file
// appears there, its canonical spelling differs, and a rule stored under the
// alias would match nothing. Always false off Windows and for a package
// family.
func UnresolvedShortName(path string) bool {
	if runtime.GOOS != "windows" || strings.HasPrefix(path, PackagedProgramPrefix) || !filepath.IsAbs(path) {
		return false
	}
	canonical := CanonicalProgramPath(filepath.Clean(path))
	if !HasShortNameComponent(canonical) {
		return false
	}
	if LocalPath(canonical) != nil {
		// A short-shaped name on a share is never resolved: identity opens
		// nothing there.
		return true
	}
	prefix := filepath.VolumeName(canonical) + string(os.PathSeparator)
	for _, part := range pathComponents(canonical) {
		prefix = filepath.Join(prefix, part)
		if shortNameComponent.MatchString(part) {
			observeOpen(prefix)
			if _, err := os.Lstat(prefix); err != nil {
				return true
			}
		}
	}
	return false
}

// CanonicalProgramPath resolves path to the one spelling it treats as the
// true name of the file it names: on Windows, a short DOS 8.3 name component
// expands to its long form. A short-name spelling and a long-name spelling of
// the same program compare equal under CanonicalProgramPath. A path this
// cannot resolve, including one that names no existing file and one LocalPath
// refuses, which is never read, comes back unchanged: an exact comparison
// against it still refuses exactly what it refused before.
func CanonicalProgramPath(path string) string {
	return canonicalProgramPath(path)
}

// NormalizeSubjectProgram gives an ordinary image path the spelling used for
// caller subjects. MSIX package identities retain their stable family name,
// and a box subject (identity ID-O1) its own spelling.
// Validation remains the caller's responsibility; an unresolvable path keeps
// its cleaned spelling and does not prove that a file exists. It resolves the
// path against the filesystem: a store normalizes a subject once, when it
// writes it, and checks a stored subject on read with ValidSubjectProgram,
// which reads no filesystem.
func NormalizeSubjectProgram(program string) string {
	// A box subject is a name; Clean would turn its slash into a backslash.
	if strings.HasPrefix(program, PackagedProgramPrefix) || ValidOneBoxSubject(program) {
		return program
	}
	return CanonicalProgramPath(filepath.Clean(program))
}

// SameSubjectProgram compares two subject program names. Invalid or relative
// input never matches, even when both inputs have the same spelling.
func SameSubjectProgram(a, b string) bool {
	if !comparableSubjectProgram(a) || !comparableSubjectProgram(b) {
		return false
	}
	return SameNormalizedSubjectProgram(NormalizeSubjectProgram(a), NormalizeSubjectProgram(b))
}

// SameSubjectProgramKeyed is SameSubjectProgram with each side's ProgramKey
// read through key, which receives the normalized name.
func SameSubjectProgramKeyed(a, b string, key func(string) string) bool {
	if !comparableSubjectProgram(a) || !comparableSubjectProgram(b) {
		return false
	}
	a, b = NormalizeSubjectProgram(a), NormalizeSubjectProgram(b)
	return SameNormalizedSubjectProgramKeyed(a, b, func() string { return key(a) }, func() string { return key(b) })
}

// SameNormalizedSubjectProgram compares two subject programs that are already
// in the spelling NormalizeSubjectProgram gives. Byte-equal names are one
// program, and a package family is a name and compares only by SamePathName.
// When both programs exist on a local drive, file identity decides
// (ProgramKey): an 8.3 alias and its long name are one program, and two
// files whose names differ only in case, as a case-sensitive folder holds
// them, are two. When either does not exist, holds a link, or LocalPath
// refuses it, such as a program run from a share, the names decide
// (SamePathName), and nothing is opened for a refused one. Invalid input
// never matches.
func SameNormalizedSubjectProgram(a, b string) bool {
	return SameNormalizedSubjectProgramKeyed(a, b, func() string { return ProgramKey(a) }, func() string { return ProgramKey(b) })
}

// SameNormalizedSubjectProgramKeyed is SameNormalizedSubjectProgram with each
// side's ProgramKey supplied by the caller, so a caller comparing one program
// with many reads each file identity once. keyA and keyB are called only when
// the names are not byte-equal.
func SameNormalizedSubjectProgramKeyed(a, b string, keyA, keyB func() string) bool {
	// A box subject is one box's name: it equals only its own spelling
	// (identity ID-O1).
	if strings.HasPrefix(a, BoxSubjectPrefix) || strings.HasPrefix(b, BoxSubjectPrefix) {
		return a == b && ValidOneBoxSubject(a)
	}
	if !ValidSubjectProgram(a) || !ValidSubjectProgram(b) {
		return false
	}
	// Both sides take the fixed alias spelling, which reads no filesystem: a
	// subject stored before that spelling existed compares in it too.
	a, b = aliasSpelling(a), aliasSpelling(b)
	if a == b {
		return true
	}
	if strings.HasPrefix(a, PackagedProgramPrefix) || strings.HasPrefix(b, PackagedProgramPrefix) {
		return SamePathName(a, b)
	}
	ka := keyA()
	if ka == "" {
		return SamePathName(a, b)
	}
	kb := keyB()
	if kb == "" {
		return SamePathName(a, b)
	}
	return ka == kb
}

// FollowedProgramKey is the file identity of program with every link on its
// path followed: a junction or symbolic link and its target share it. It
// serves only a match that refuses, such as a deny, which a program must not
// escape by naming itself through a link. A package family, a box subject, a
// program that does not exist and one LocalPath refuses have none.
func FollowedProgramKey(program string) string {
	if strings.HasPrefix(program, PackagedProgramPrefix) || strings.HasPrefix(program, BoxSubjectPrefix) {
		return ""
	}
	key, err := FileKey(CanonicalProgramPath(program))
	if err != nil {
		return ""
	}
	return key
}

// ProgramKey is the file identity a subject program compares by: the file
// key of a path program that exists on a local drive, and "" for a package
// family, a box subject, a program that does not exist and one LocalPath
// refuses, which compare by name alone. A path that holds a symbolic link,
// or on Windows a junction, has no key either: a program that swapped a folder in its
// own path for a link after its proof would otherwise share the link
// target's key and that program's subject.
func ProgramKey(program string) string {
	if strings.HasPrefix(program, PackagedProgramPrefix) || strings.HasPrefix(program, BoxSubjectPrefix) {
		return ""
	}
	if err := olderPath(program); err != nil {
		return ""
	}
	// The fixed system aliases, such as /var on macOS, take their own
	// spelling first (CanonicalProgramPath); any other link refuses the key.
	key, err := programFileKey(CanonicalProgramPath(program))
	if err != nil {
		return ""
	}
	return key
}

func comparableSubjectProgram(program string) bool {
	if strings.HasPrefix(program, BoxSubjectPrefix) {
		return ValidOneBoxSubject(program)
	}
	if strings.HasPrefix(program, PackagedProgramPrefix) {
		return ValidSubjectProgram(program)
	}
	return len(program) > 0 && len(program) <= 4096 && filepath.IsAbs(program) && !strings.ContainsAny(program, "\x00\r\n")
}

// ValidSubjectProgram reports whether program is a subject program as
// SubjectProgram names one: msix:<package family name>, or a clean absolute
// path of at most 4096 bytes without NUL, CR or LF, and on Windows without a
// colon after its volume name: a data stream of a file holds other code than
// the file (coordinator ruling D3, 2026-10-21).
func ValidSubjectProgram(program string) bool {
	if family, ok := strings.CutPrefix(program, PackagedProgramPrefix); ok {
		return packageFamily.MatchString(family)
	}
	return len(program) > 0 && len(program) <= 4096 && filepath.IsAbs(program) && filepath.Clean(program) == program &&
		!strings.ContainsAny(program, "\x00\r\n") && !streamSpelling(program)
}
