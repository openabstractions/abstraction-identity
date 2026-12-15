package identity

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// AddressRecipe is the version of the order ProgramAddress applies.
const AddressRecipe = 1

// ErrPackageUnknown reports a package fact of a program that could not be
// read now. Its address is then not known: nothing is decided or saved
// under another, and a later read decides.
var ErrPackageUnknown = errors.New("identity: the program's package is not known now")

// errNoPackages is the answer of a system without Windows packages.
var errNoPackages = errors.New("identity: MSIX packages are Windows only")

// factReads is how many times a package fact is read before it is left
// unknown. These reads get no deadline from their caller, so they follow
// each other at once; a caller with a deadline reads again within it.
const factReads = 3

// readFact reads one package fact, again at once after an error that does
// not answer it, up to factReads times.
func readFact[T any](read func() (T, error), answered func(error) bool) (T, error) {
	var v T
	var err error
	for range factReads {
		v, err = read()
		if err == nil || answered(err) {
			return v, err
		}
	}
	return v, err
}

// notInstalled reports an error that answers: no such package is installed.
func notInstalled(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// never reports no error as an answer.
func never(error) bool { return false }

// ProgramFacts is what OpenAbstractions has proven about one program: its
// clean absolute path, the installed package Windows reports it in, its code
// identity and proof, and the box it runs in.
type ProgramFacts struct {
	// Path is the program's clean absolute path.
	Path string
	// Box is the subject of the OA box the program runs in, "" outside one.
	Box string
	// Package is the full name of the installed package whose folder, as
	// Windows reports it, holds the file by file identity; "" for none.
	Package string
	// PackageRooted reports that the package folder lies directly in the OS
	// package root, %ProgramFiles%\WindowsApps.
	PackageRooted bool
	// PackageSigned reports a package with a Store, Enterprise or System
	// signature.
	PackageSigned bool
	// PackageUnknown is an error that is ErrPackageUnknown when a package
	// fact could not be read now; the package facts are then unset.
	PackageUnknown error
	// Code and Proof are the program file's code identity.
	Code  Code
	Proof Proof
	// canonical is Path's CanonicalProgramPath where the facts' source
	// already read it, "" otherwise.
	canonical string
}

// canonicalPath is CanonicalProgramPath of the facts' clean path.
func (f ProgramFacts) canonicalPath() string {
	if f.canonical != "" {
		return f.canonical
	}
	return CanonicalProgramPath(filepath.Clean(f.Path))
}

// ProgramAddress is the subject a saved permission names for the program the
// facts describe, by the order of AddressRecipe. The first kind that holds
// names the program:
//   - a process in an OA box: its box subject;
//   - a signed program that states its product and runs no foreign code:
//     publisher:<maker>/<product>;<file> (PublisherSubject);
//   - a program in an installed Windows package folder directly in the OS
//     package root, with a Store, Enterprise or System signature, that runs
//     no foreign code, read from its image, or that is the interpreter of a
//     reviewed shared interpreter package: msix:<family>;
//   - every other program: its canonical path.
//
// ok is false when the facts name no absolute path and no box, and when
// no publisher names the program and its package facts are unknown.
func ProgramAddress(f ProgramFacts) (string, bool) {
	if f.Box != "" {
		return f.Box, ValidOneBoxSubject(f.Box)
	}
	if !filepath.IsAbs(f.Path) || strings.HasPrefix(f.Path, PackagedProgramPrefix) || strings.HasPrefix(f.Path, BoxSubjectPrefix) {
		return "", false
	}
	path := filepath.Clean(f.Path)
	if publisher, ok := PublisherSubject(path, f.Code, f.Proof); ok {
		return publisher, true
	}
	if f.PackageUnknown != nil {
		return "", false
	}
	if family, ok := packageAddress(path, f); ok {
		return PackagedProgramPrefix + family, true
	}
	return f.canonicalPath(), true
}

// packageAddress is the family of the facts' package when the program is
// named by it: an installed, rooted, Store-, Enterprise- or System-signed
// package whose program runs no foreign code.
func packageAddress(path string, f ProgramFacts) (string, bool) {
	if f.Package == "" || !f.PackageRooted || !f.PackageSigned {
		return "", false
	}
	family, ok := PackageFamily(f.Package)
	if !ok {
		return "", false
	}
	if SharedInterpreterPackage(family) && SharedInterpreterFileName(path) {
		// A reviewed interpreter package holds no other program: its
		// address is the interpreter's own, and every answer given to it
		// covers every script it runs.
		_, read := imageForeignCodeRead(path)
		return family, read
	}
	if ClassifyProgram(path, f.Code).RunsForeignCode || ClassifyProgram(PackagedProgramPrefix+family, f.Code).RunsForeignCode {
		return "", false
	}
	// The package address needs the image read: an image that cannot be
	// read gives no evidence that it runs no foreign code.
	if evidence, read := imageForeignCodeRead(path); !read || evidence != "" {
		return "", false
	}
	return family, true
}

// FactsOfPeer fills the facts of a running process: its path at pathProof,
// its box, the installed package whose folder holds its image, and its code
// identity. The process's own package identity never stands in for the
// folder facts.
func FactsOfPeer(p *Peer, pathProof Proof) (ProgramFacts, error) {
	path, err := peerProgramPath(p, pathProof)
	if err != nil {
		return ProgramFacts{}, err
	}
	f := ProgramFacts{Path: path}
	if box, ok := BoxSubjectOf(p); ok {
		f.Box = box
		return f, nil
	}
	f.canonical = p.canonicalImagePath(path)
	f.Code, f.Proof = p.Code.Get()
	carried, _ := p.Package.AtLeast(ProofSigned)
	fillPackageFacts(&f, nil, carried)
	return f, nil
}

// FactsOfHeldFile fills the facts of a held file at path, with the code
// identity the caller verified through the handle. The package facts hold
// only when file, when given, is the file at path.
func FactsOfHeldFile(file *os.File, path string, code Code, proof Proof) ProgramFacts {
	f := ProgramFacts{Code: code, Proof: proof}
	if !filepath.IsAbs(path) {
		return f
	}
	f.Path = filepath.Clean(path)
	fillPackageFacts(&f, file, "")
	return f
}

// fillPackageFacts sets the package facts of f.Path. carried is the package
// full name the process carries, "" for none: Windows' folder for it is
// asked first, and the file must lie in it by file identity.
func fillPackageFacts(f *ProgramFacts, file *os.File, carried string) {
	full, folder, ok := carriedPackageOf(f.Path, carried)
	var err error
	if !ok {
		full, folder, ok, err = installedPackageOf(f.Path)
	}
	if err != nil {
		f.PackageUnknown = err
		return
	}
	if !ok {
		return
	}
	if file != nil {
		key, err := fileid.FileKeyOf(file)
		if err != nil || key == "" || key != ProgramKey(f.Path) {
			return
		}
	}
	rooted, err := readFact(func() (bool, error) { return packageRooted(folder) }, never)
	if err != nil {
		f.PackageUnknown = unknownPackage(err)
		return
	}
	signed, err := readFact(func() (bool, error) { return packageSigned(full) }, never)
	if err != nil {
		f.PackageUnknown = unknownPackage(err)
		return
	}
	f.Package, f.PackageRooted, f.PackageSigned = full, rooted, signed
}

// unknownPackage is err as ErrPackageUnknown.
func unknownPackage(err error) error { return fmt.Errorf("%w: %w", ErrPackageUnknown, err) }

// installedPackageOf is the installed package whose folder, as Windows
// reports it for the full name, holds path by file identity, and that
// folder. Only a folder named as a package full name is asked about, and
// Windows' answer decides. An answer that cannot be read now is an error
// that is ErrPackageUnknown.
func installedPackageOf(path string) (full, folder string, ok bool, err error) {
	if !filepath.IsAbs(path) || LocalPath(path) != nil {
		return "", "", false, nil
	}
	path = filepath.Clean(path)
	for dir := filepath.Dir(path); filepath.Dir(dir) != dir; dir = filepath.Dir(dir) {
		full := filepath.Base(dir)
		if _, ok := PackageFamily(full); !ok {
			continue
		}
		root, err := readFact(func() (string, error) { return packageInstallPath(full) }, notInstalled)
		if notInstalled(err) {
			return "", "", false, nil
		}
		if err != nil {
			return "", "", false, unknownPackage(err)
		}
		root = filepath.Clean(root)
		if !within(path, root) {
			return "", "", false, nil
		}
		return full, root, true, nil
	}
	return "", "", false, nil
}

// carriedPackageOf is the carried package and its folder when Windows
// reports a folder for it that holds path by file identity.
func carriedPackageOf(path, carried string) (full, folder string, ok bool) {
	if _, ok := PackageFamily(carried); !ok || LocalPath(path) != nil {
		return "", "", false
	}
	root, err := readFact(func() (string, error) { return packageInstallPath(carried) }, notInstalled)
	if err != nil {
		return "", "", false
	}
	root = filepath.Clean(root)
	if !within(path, root) {
		return "", "", false
	}
	return carried, root, true
}

// peerProgramPath is p's clean absolute image path at pathProof.
func peerProgramPath(p *Peer, pathProof Proof) (string, error) {
	if p == nil {
		return "", errNoPeer
	}
	path, err := p.Path.AtLeast(pathProof)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", errRelativeProgram
	}
	return filepath.Clean(path), nil
}

// Package origins Windows records (PackageOrigin): Inbox is a System
// signature, Store a Store one, LineOfBusiness an Enterprise one.
const (
	packageOriginInbox          = 2
	packageOriginStore          = 3
	packageOriginLineOfBusiness = 6
)

// trustedPackageOrigin reports a Store, Enterprise or System signature.
func trustedPackageOrigin(origin uint32) bool {
	return origin == packageOriginInbox || origin == packageOriginStore || origin == packageOriginLineOfBusiness
}

// inPackageRoot reports a package folder directly in the OS package root,
// compared by name.
func inPackageRoot(folder string) (bool, error) {
	root, err := packageRootDir()
	if errors.Is(err, errNoPackages) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return SamePathName(filepath.Dir(folder), filepath.Clean(root)), nil
}

// PackagePathParts splits a path inside a package folder that lies directly
// in the OS package root, compared by name: the package full name and the
// path inside the folder. It reads a saved subject and opens nothing. A
// package root that cannot be read now is an error that is
// ErrPackageUnknown.
func PackagePathParts(path string) (full, relative string, ok bool, err error) {
	if !filepath.IsAbs(path) {
		return "", "", false, nil
	}
	path = filepath.Clean(path)
	for dir := filepath.Dir(path); filepath.Dir(dir) != dir; dir = filepath.Dir(dir) {
		name := filepath.Base(dir)
		if _, ok := PackageFamily(name); !ok {
			continue
		}
		rooted, err := readFact(func() (bool, error) { return packageRooted(dir) }, never)
		if err != nil {
			return "", "", false, unknownPackage(err)
		}
		if !rooted {
			return "", "", false, nil
		}
		// dir is one of path's own parents, so path begins with dir and a
		// separator.
		return name, path[len(dir)+1:], true, nil
	}
	return "", "", false, nil
}

// PackageVersionBefore reports that the package full name former carries a
// lower version than current. Names whose versions do not parse compare as
// not before.
func PackageVersionBefore(former, current string) bool {
	a, okA := packageVersion(former)
	b, okB := packageVersion(current)
	if !okA || !okB {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// packageVersion is the four parts of a full name's version.
func packageVersion(full string) ([4]uint64, bool) {
	var v [4]uint64
	parts := strings.Split(full, "_")
	if len(parts) != 5 {
		return v, false
	}
	fields := strings.Split(parts[1], ".")
	if len(fields) != 4 {
		return v, false
	}
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 16)
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// InstalledPackageFamily is the family of the installed package whose folder,
// as Windows reports it, holds path by file identity, when that folder lies
// directly in the OS package root and the package has a Store, Enterprise or
// System signature. A fact that cannot be read now is an error that is
// ErrPackageUnknown.
func InstalledPackageFamily(path string) (string, bool, error) {
	var f ProgramFacts
	f.Path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return "", false, nil
	}
	fillPackageFacts(&f, nil, "")
	if f.PackageUnknown != nil {
		return "", false, f.PackageUnknown
	}
	if f.Package == "" || !f.PackageRooted || !f.PackageSigned {
		return "", false, nil
	}
	family, ok := PackageFamily(f.Package)
	return family, ok, nil
}
