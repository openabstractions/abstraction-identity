package identity

import "sync"

var installFolderSource struct {
	mu sync.Mutex
	fn func() string
}

// SetInstallFolderSource registers the function that names OA's per-machine
// install folder. The storage layout package registers it.
func SetInstallFolderSource(fn func() string) {
	installFolderSource.mu.Lock()
	installFolderSource.fn = fn
	installFolderSource.mu.Unlock()
}

func installFolder() string {
	installFolderSource.mu.Lock()
	fn := installFolderSource.fn
	installFolderSource.mu.Unlock()
	if fn == nil {
		return ""
	}
	return fn()
}

// InstallFolder names OA's per-machine install folder, "" when none is
// registered. Containment in it is checked by file identity
// (InstallFolderImage); this name only locates files there.
func InstallFolder() string { return installFolder() }
