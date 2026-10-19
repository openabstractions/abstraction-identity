package identity

import (
	"errors"
	"path/filepath"
)

// packageInstallPath is the folder an installed package's files live in;
// tests replace it.
var packageInstallPath = packagePathByFullName

// SubjectProgram names the program a service's rights, credentials and
// inference decisions are about. A Windows caller whose package identity is
// proven at ProofSigned, and whose image lies inside that package's installed
// folder, is msix:<package family name>: the image path of a packaged app
// changes with every package version, and the family does not. The folder check
// is needed because any process of the account can start an arbitrary program
// with an installed package's identity (Invoke-CommandInDesktopPackage), while
// it cannot write into the package's folder under WindowsApps. Every other
// caller, including a descendant of a packaged app, which has no identity of its
// own, is its clean absolute image path at pathProof or better, canonicalized:
// a peer launched through a short DOS 8.3 alias names the same subject as one
// launched through the long spelling of the same file (CanonicalProgramPath).
// A process inside an OA box is box:<app>/<workspace> (ID-O1).
func SubjectProgram(p *Peer, pathProof Proof) (string, error) {
	if p == nil {
		return "", errors.New("identity: no peer")
	}
	path, err := p.Path.AtLeast(pathProof)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("identity: the program path is not absolute")
	}
	path = filepath.Clean(path)
	// A process inside an OA box acts as the box, whatever its image, an
	// interpreter included (ID-O1). The box comes from the kernel's token.
	if subject, ok := BoxSubjectOf(p); ok {
		return subject, nil
	}
	if full, err := p.Package.AtLeast(ProofSigned); err == nil {
		if family, ok := PackageFamily(full); ok {
			if root, err := packageInstallPath(full); err == nil && within(path, filepath.Clean(root)) {
				return PackagedProgramPrefix + family, nil
			}
		}
	}
	return CanonicalProgramPath(path), nil
}

// within reports whether path lies inside folder, by file identity (Within).
func within(path, folder string) bool {
	ok, _ := Within(path, folder)
	return ok
}

// PackagedProgram is the subject program a record names for the program file
// at path when the file lies inside an installed MSIX package's folder:
// msix:<package family name>, the subject SubjectProgram gives that
// package's own processes (ruling 40's second addendum: a key minted for a
// packaged program names its family). The folder is the package's only when
// Windows reports it as the install folder of the package full name it is
// named by, and path lies in it by file identity. An app execution alias,
// the python.exe the Microsoft Store puts on the program search path among
// them, names the program it starts, which is judged the same way. ok is
// false for every other path, and on platforms without packages.
func PackagedProgram(path string) (string, bool) {
	if !filepath.IsAbs(path) || LocalPath(path) != nil {
		return "", false
	}
	path = filepath.Clean(path)
	if family, ok := packagedProgramFolder(path); ok {
		return family, true
	}
	if target, ok := appExecLinkTarget(path); ok && LocalPath(target) == nil {
		return packagedProgramFolder(target)
	}
	return "", false
}

// packagedProgramFolder is PackagedProgram for a clean absolute path, by the
// installed package folder it lies in.
func packagedProgramFolder(path string) (string, bool) {
	for dir := filepath.Dir(path); filepath.Dir(dir) != dir; dir = filepath.Dir(dir) {
		full := filepath.Base(dir)
		family, ok := PackageFamily(full)
		if !ok {
			continue
		}
		if root, err := packageInstallPath(full); err == nil && within(path, filepath.Clean(root)) {
			return PackagedProgramPrefix + family, true
		}
		return "", false
	}
	return "", false
}
