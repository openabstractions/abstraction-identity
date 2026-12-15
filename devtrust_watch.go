package identity

import (
	"log/slog"
	"reflect"
	"sync"
)

// devTrustList is the machine's development trust list as this process
// last read it, and its generation. The generation grows when a read finds
// another folder or another list, and joins the code verdict cache key, so a
// removed key ends the standing of every verdict that named it at its next
// decision. A reread that finds the same list keeps the generation, and the
// verdicts reached under it stay reusable.
type devTrustList struct {
	mu     sync.Mutex
	folder string
	keys   []DevKey
	gen    uint64
	read   bool
	// unwatched rereads the list at every use while no watch reports
	// its changes.
	unwatched bool
	// configured is the folder the host named with SetDevTrustFolder, and
	// configuredSet reports that it named one.
	configured    string
	configuredSet bool
}

var devTrust = &devTrustList{unwatched: true}

// DevTrustKeys is the machine's development trust list and its generation.
// The list is read when first asked and again after DevTrustChanged.
func DevTrustKeys() ([]DevKey, uint64) {
	return devTrust.current(devTrustFolder())
}

// SetDevTrustFolder names the machine's development trust list folder. The
// host sets it once at start, before the first decision; a later call with
// another folder is ignored with one log line. Until it is set, and when it
// is set empty, there is no development trust list, and a development-signed
// image reads as unsigned.
func SetDevTrustFolder(folder string) {
	devTrust.mu.Lock()
	defer devTrust.mu.Unlock()
	if devTrust.configuredSet {
		if folder != devTrust.configured {
			slog.Warn("identity: dev trust list folder already set; the new folder is ignored", "folder", devTrust.configured, "ignored", folder)
		}
		return
	}
	devTrust.configured, devTrust.configuredSet, devTrust.read = folder, true, false
}

// devTrustSource resolves the folder when no host named one. The storage
// layout package registers it, so every process that links layout finds
// the machine's trust list without a call of its own.
var devTrustSource struct {
	mu sync.Mutex
	fn func() string
}

// SetDevTrustFolderSource registers the function that resolves the trust
// list folder at its first use when SetDevTrustFolder was not called.
func SetDevTrustFolderSource(fn func() string) {
	devTrustSource.mu.Lock()
	devTrustSource.fn = fn
	devTrustSource.mu.Unlock()
}

// DevTrustFolder is the machine's development trust list folder: the one
// SetDevTrustFolder named, else the registered source's answer, else empty.
func DevTrustFolder() string { return devTrustFolder() }

// devTrustFolder is the folder SetDevTrustFolder named, or the folder the
// registered source resolves at first use, or empty.
func devTrustFolder() string {
	devTrust.mu.Lock()
	if devTrust.configuredSet {
		defer devTrust.mu.Unlock()
		return devTrust.configured
	}
	devTrust.mu.Unlock()
	devTrustSource.mu.Lock()
	fn := devTrustSource.fn
	devTrustSource.mu.Unlock()
	if fn == nil {
		return ""
	}
	SetDevTrustFolder(fn())
	devTrust.mu.Lock()
	defer devTrust.mu.Unlock()
	return devTrust.configured
}

// DevTrustChanged marks the list for a fresh read at its next use. The host
// that runs the decisions calls it for each change its watch of the
// trust list folder reports.
func DevTrustChanged() {
	devTrust.mu.Lock()
	devTrust.read = false
	devTrust.mu.Unlock()
}

// SetDevTrustWatched reports whether a watch of the trust list folder reports its
// changes. Until a host reports true, and after it reports false, the list
// is read again at every use.
func SetDevTrustWatched(watched bool) {
	devTrust.mu.Lock()
	devTrust.unwatched, devTrust.read = !watched, false
	devTrust.mu.Unlock()
}

func (l *devTrustList) current(folder string) ([]DevKey, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	moved := folder != l.folder
	if moved || l.unwatched {
		l.folder, l.read = folder, false
	}
	if !l.read {
		l.read = true
		var keys []DevKey
		var err error
		if folder != "" {
			keys, err = ReadDevTrust(folder)
		}
		if moved || l.gen == 0 || !reflect.DeepEqual(keys, l.keys) {
			l.gen++
		}
		if err != nil {
			slog.Warn("identity: dev trust list ignored", "folder", folder, "generation", l.gen, "error", err)
		}
		l.keys = keys
	}
	return l.keys, l.gen
}
