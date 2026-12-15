package identity

import (
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
)

// packageInstallPath is the folder an installed package's files live in.
// A package that is not installed answers an error that is
// fs.ErrNotExist; any other error leaves the answer unknown. Tests replace
// it.
var packageInstallPath = packagePathByFullName

// packageRooted reports a package folder directly in the OS package root,
// %ProgramFiles%\WindowsApps. An error leaves the answer unknown. Tests
// replace it.
var packageRooted = inPackageRoot

// packageSigned reports an installed package with a Store, Enterprise or
// System signature. An error leaves the answer unknown. Tests replace it.
var packageSigned = packageOriginTrusted

// SubjectProgram names the program a service's rights, credentials and
// inference decisions are about: the address ProgramAddress gives the facts
// of p (FactsOfPeer), with the clean absolute image path at pathProof in
// place of a publisher address. Rights converts that path to its publisher
// subject under its own record conditions. A process in an
// installed Windows package folder directly in the OS package root, with a
// Store, Enterprise or System signature, that states no product and runs no
// foreign code, is msix:<package family name>, whether or not it carries the
// package identity: its image path changes with every package version and
// the family does not. A path is canonicalized: a peer launched through a
// short DOS 8.3 alias names the same subject as one launched through the
// long spelling of the same file (CanonicalProgramPath). A process inside an
// OA box is box:<app>/<workspace>. A program whose package facts
// cannot be read now, and that no publisher names, answers an error that is
// ErrPackageUnknown: the call is not named, and the next one reads again.
func SubjectProgram(p *Peer, pathProof Proof) (string, error) {
	f, err := FactsOfPeer(p, pathProof)
	if err != nil {
		return "", err
	}
	if f.Box != "" {
		return f.Box, nil
	}
	address, ok := ProgramAddress(f)
	if !ok && f.PackageUnknown != nil {
		slog.Warn("identity: the program's package could not be read now; this call is not named", "program", f.Path, "error", f.PackageUnknown)
		return "", f.PackageUnknown
	}
	if ok && strings.HasPrefix(address, PackagedProgramPrefix) {
		return address, nil
	}
	return f.canonicalPath(), nil
}

var (
	errNoPeer          = errors.New("identity: no peer")
	errRelativeProgram = errors.New("identity: the program path is not absolute")
)

// within reports whether path lies inside folder, by file identity (Within).
func within(path, folder string) bool {
	ok, _ := Within(path, folder)
	return ok
}

// PackagedProgram is the subject program a record names for the program file
// at path when ProgramAddress names it by its package: msix:<package family
// name>, the subject SubjectProgram gives that program's processes. The
// file's code identity is read from the file. An app execution alias, the
// python.exe the Microsoft Store puts on the program search path among them,
// names the program it starts, which is judged the same way. ok is false for
// every other path, and on platforms without packages. A package that
// cannot be read now answers an error that is ErrPackageUnknown, and no
// address.
func PackagedProgram(path string) (string, bool, error) {
	if !filepath.IsAbs(path) || LocalPath(path) != nil {
		return "", false, nil
	}
	path = filepath.Clean(path)
	if address, ok, err := packagedAddressOfPath(path); ok || err != nil {
		return address, ok, err
	}
	if target, ok := appExecLinkTarget(path); ok && LocalPath(target) == nil {
		return packagedAddressOfPath(filepath.Clean(target))
	}
	return "", false, nil
}

// packagedAddressOfPath is PackagedProgram for a clean absolute path.
func packagedAddressOfPath(path string) (string, bool, error) {
	_, _, ok, err := installedPackageOf(path)
	if err != nil || !ok {
		return "", false, err
	}
	code, proof, _ := VerifyFile(path, nil)
	facts := FactsOfHeldFile(nil, path, code, proof)
	address, ok := ProgramAddress(facts)
	if facts.PackageUnknown != nil {
		return "", false, facts.PackageUnknown
	}
	if !ok || !strings.HasPrefix(address, PackagedProgramPrefix) {
		return "", false, nil
	}
	return address, true, nil
}
