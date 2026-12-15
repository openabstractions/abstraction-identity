//go:build oa_identitytest

package identity

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"testing"
)

// IdentityTestFacts supplies synthetic facts only to explicitly tagged tests.
// Process, Code, native bindings and ordinary production constructors stay absent.
type IdentityTestFacts struct {
	User        User
	Path        string
	Package     string
	PackageRoot string
	// A package folder's parent stands for the OS package root.
	// PackageLoose marks a package registered from a folder outside it;
	// PackageDeveloper one without a Store, Enterprise or
	// System signature.
	PackageLoose     bool
	PackageDeveloper bool
	// PackageUnread, when set, runs before each read of the package's
	// signature and of the OS package root; an error it returns is the
	// read's error.
	PackageUnread func() error
}

var identityTestPackageMu sync.Mutex

// IdentityTestPeers exists only with oa_identitytest. Use identitytest.New in
// tagged service tests; no ordinary receiving path can construct these facts.
// Package fixtures hold the package resolver until cleanup. Overlapping package
// acquisitions, including a repeated call in one test, refuse promptly.
func IdentityTestPeers(t testing.TB, facts ...IdentityTestFacts) []*Peer {
	t.Helper()
	roots := map[string]string{}
	loose, developer := map[string]bool{}, map[string]bool{}
	var unread []func() error
	for _, f := range facts {
		if f.Package == "" {
			continue
		}
		if !filepath.IsAbs(f.PackageRoot) {
			t.Fatal("identitytest: absolute package root required")
		}
		if old, ok := roots[f.Package]; ok && old != f.PackageRoot {
			t.Fatal("identitytest: conflicting package roots")
		}
		roots[f.Package] = f.PackageRoot
		loose[filepath.Clean(f.PackageRoot)] = f.PackageLoose
		developer[f.Package] = f.PackageDeveloper
		if f.PackageUnread != nil {
			unread = append(unread, f.PackageUnread)
		}
	}
	if len(roots) != 0 {
		if !identityTestPackageMu.TryLock() {
			t.Fatal("identitytest: package resolver already in use")
			return nil
		}
		prior, priorRooted, priorSigned := packageInstallPath, packageRooted, packageSigned
		fail := func() error {
			for _, read := range unread {
				if err := read(); err != nil {
					return err
				}
			}
			return nil
		}
		packageRooted = func(folder string) (bool, error) {
			if err := fail(); err != nil {
				return false, err
			}
			for root, isLoose := range loose {
				if !isLoose && SamePathName(filepath.Dir(filepath.Clean(folder)), filepath.Dir(root)) {
					return true, nil
				}
			}
			return false, nil
		}
		packageSigned = func(full string) (bool, error) {
			if err := fail(); err != nil {
				return false, err
			}
			_, ok := developer[full]
			return ok && !developer[full], nil
		}
		packageInstallPath = func(full string) (string, error) {
			if root, ok := roots[full]; ok {
				return root, nil
			}
			return "", fmt.Errorf("identitytest: undeclared package: %w", fs.ErrNotExist)
		}
		t.Cleanup(func() {
			packageInstallPath, packageRooted, packageSigned = prior, priorRooted, priorSigned
			identityTestPackageMu.Unlock()
		})
	}
	peers := make([]*Peer, len(facts))
	for i, f := range facts {
		p := &Peer{Platform: "identitytest", Transport: "fixture"}
		p.User = attr("user", f.User, ProofKernel, "oa_identitytest synthetic user")
		if f.Path != "" {
			p.Path = attr("path", f.Path, ProofBound, "oa_identitytest synthetic image")
		}
		if f.Package != "" {
			p.Package = attr("package", f.Package, ProofSigned, "oa_identitytest synthetic package")
		}
		peers[i] = p
	}
	return peers
}
