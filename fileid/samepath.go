package fileid

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// SamePath reports whether a and b name one file, existing or not, as the
// volume holding them decides. When both exist, file identity answers
// (SameFile): an 8.3 alias, a junction or symbolic link and its target, and a
// \\?\ spelling of the same path are one file. When one exists and the other
// does not, they are two files. When neither exists, their folders are
// compared the same way and the two last names by the rule of the nearest
// existing folder above them, which the folders still to be created inherit:
// that folder is asked whether it keeps the two names apart, by creating one
// under a name of OpenAbstractions' own and looking for the other, and the
// answer is remembered. Two empty names are one; an empty name and another
// are two.
//
// A path LocalPath refuses, such as one on a share, is never opened: SamePath
// answers whether the two are one name (SameName) together with the refusal,
// so a record or a setting still matches its own spelling and a caller that
// must not decide without the volume refuses on the error. When a path cannot
// be read, SamePath answers false with the error. Rights subjects, program
// identity and containment guards ask SameFile, SameSubjectProgram and Within.
func SamePath(a, b string) (bool, error) {
	return at(a).same(at(b), Place.sameName)
}

// samePath is SamePath for two clean absolute local paths.
func samePath(a, b string) (bool, error) {
	ka, errA := fileKey(a)
	kb, errB := fileKey(b)
	switch {
	case errA == nil && errB == nil:
		return ka == kb, nil
	case errA == nil && errors.Is(errB, fs.ErrNotExist), errB == nil && errors.Is(errA, fs.ErrNotExist):
		// One spelling resolves and the other does not: the volume keeps
		// them apart.
		return false, nil
	case errA != nil && !errors.Is(errA, fs.ErrNotExist):
		return false, errA
	case errB != nil && !errors.Is(errB, fs.ErrNotExist):
		return false, errB
	}
	da, na := filepath.Split(a)
	db, nb := filepath.Split(b)
	if na == "" || nb == "" {
		return false, nil
	}
	da, db = filepath.Clean(da), filepath.Clean(db)
	if da != db {
		same, err := samePath(da, db)
		if err != nil || !same {
			return false, err
		}
	}
	if na == nb {
		return true, nil
	}
	if !mayFold(na, nb) {
		return false, nil
	}
	return foldsTogether(nearestFolder(da), na, nb), nil
}

// mayFold keeps the probe off the common case: two names of ASCII bytes that
// still differ after A-Z is folded are two names on every volume, since case
// mapping and Unicode normalisation leave ASCII apart from the letters.
func mayFold(x, y string) bool {
	ascii := func(s string) bool {
		for i := 0; i < len(s); i++ {
			if s[i] >= 0x80 {
				return false
			}
		}
		return true
	}
	if !ascii(x) || !ascii(y) {
		return true
	}
	if len(x) != len(y) {
		return false
	}
	lower := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + 32
		}
		return c
	}
	for i := 0; i < len(x); i++ {
		if lower(x[i]) != lower(y[i]) {
			return false
		}
	}
	return true
}

// nearestFolder is the closest folder at or above dir that exists: on
// Windows a folder's case sensitivity is inherited from its parent when it is
// created, so the nearest existing folder decides for those still to be made.
func nearestFolder(dir string) string {
	for {
		observeOpen(dir)
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			return ""
		}
		dir = up
	}
}

var folded sync.Map

// foldsTogether asks dir whether it keeps x and y as two names: it creates x
// under a name of its own, looks for y under the same prefix, and removes
// what it made, so neither destination is created by being asked about.
func foldsTogether(dir, x, y string) bool {
	if dir == "" {
		return false
	}
	if x > y {
		x, y = y, x
	}
	key := dir + "\x00" + x + "\x00" + y
	if v, ok := folded.Load(key); ok {
		return v.(bool)
	}
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return false
	}
	tag := ".abstraction-samepath-" + hex.EncodeToString(seed[:]) + "-"
	made := filepath.Join(dir, tag+x)
	observeOpen(made)
	f, err := os.OpenFile(made, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	f.Close()
	defer os.Remove(made)
	mine, err := os.Stat(made)
	if err != nil {
		return false
	}
	other, err := os.Stat(filepath.Join(dir, tag+y))
	same := err == nil && os.SameFile(mine, other)
	folded.Store(key, same)
	return same
}

// SameName reports whether a and b are one stored name: each is read through
// storedSpelling, the one spelling a stored name takes (an 8.3 alias
// in an existing part expands to its long form, and on macOS /var, /tmp and
// /etc take their /private form), and the two are compared as SamePathName
// compares names. Names stored by earlier versions take the same spelling when
// read, so they match without being rewritten. Two hard links with different
// names are two names, and a junction is not followed. An empty or relative
// name matches nothing.
func SameName(a, b string) bool { return PlaceOfKey(a).sameName(PlaceOfKey(b)) }

// NameKey is the key of a stored name for a set or map: two names have one key
// exactly when SameName reports them one name. An empty or relative name keys
// as itself.
func NameKey(p string) string { return PlaceOfKey(p).Key() }

// storedSpelling is NormalizeSubjectProgram of the spelling Win32 opens: a
// \\?\ drive path keeps its prefix only while a component ends in a dot or a
// space (exactPath), and any other path loses the trailing dots and spaces
// Windows strips from a name (trimCreatedNames). Elsewhere both are p.
func storedSpelling(p string) string {
	if strings.HasPrefix(p, PackagedProgramPrefix) || strings.HasPrefix(p, BoxSubjectPrefix) {
		// A package family and a box subject are names, kept as written.
		return p
	}
	if rest := StripExtendedPathPrefix(p); rest != p && len(filepath.VolumeName(rest)) == 2 {
		p = exactPath(filepath.Clean(rest))
	} else {
		p = trimCreatedNames(p)
	}
	return NormalizeSubjectProgram(p)
}
