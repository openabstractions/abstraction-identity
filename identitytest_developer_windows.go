//go:build oa_identitytest && windows

package identity

import "testing"

// IdentityTestDeveloperMachine exists only with oa_identitytest. Until
// cleanup it sets the machine facts DeveloperMachine and InstallFolderImage
// read: the Developer Mode switch, OA's per-machine install folder, and
// which files count as owned and changed only by machine owners, a fact a
// test folder cannot have. Reading the final path from the handle and the
// containment by file identity stay the production code.
func IdentityTestDeveloperMachine(t testing.TB, developer bool, folder string, owned func(path string) error) {
	t.Helper()
	savedMode, savedOwned := developerMode, machineOwnedFile
	installFolderSource.mu.Lock()
	savedFolder := installFolderSource.fn
	installFolderSource.fn = func() string { return folder }
	installFolderSource.mu.Unlock()
	developerMode = func() bool { return developer }
	machineOwnedFile = owned
	t.Cleanup(func() {
		developerMode, machineOwnedFile = savedMode, savedOwned
		installFolderSource.mu.Lock()
		installFolderSource.fn = savedFolder
		installFolderSource.mu.Unlock()
	})
}
