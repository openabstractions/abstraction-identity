//go:build windows

package identity

// packageContainer reports whether sid is the AppContainer Windows derives
// for the package family: the container a packaged app's own processes run
// in.
func packageContainer(family, sid string) bool {
	derived, err := deriveContainerSID(family)
	return err == nil && sid != "" && derived == sid
}
