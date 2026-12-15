package identity

import (
	"path/filepath"
	"sync"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// keptSpelling is the CanonicalProgramPath of a process-instance record's
// image path, kept for the life of the record once read. A path with no
// component shaped like a short (8.3) alias is kept as expanded. Any other
// spelling is kept only when it differs from the path and names the
// record's image file by file identity at that reading; until then every
// reading expands the path afresh, as without a record.
type keptSpelling struct {
	mu        sync.Mutex
	canonical string
}

// expandProgramPath is CanonicalProgramPath; tests make it fail.
var expandProgramPath = CanonicalProgramPath

// of is the canonical spelling of path, the record's image path, whose file
// identity fileKey gives: the kept one, or a fresh expansion.
func (k *keptSpelling) of(path string, fileKey func() (string, bool)) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.canonical != "" {
		return k.canonical
	}
	if !fileid.HasShortNameComponent(path) {
		k.canonical = expandProgramPath(path)
		return k.canonical
	}
	canonical := expandProgramPath(path)
	if canonical == path {
		return canonical
	}
	want, known := fileKey()
	if got, err := fileid.FileKey(canonical); known && err == nil && got == want {
		k.canonical = canonical
	}
	return canonical
}

// canonicalImagePath is CanonicalProgramPath of path, the peer's clean image
// path. When a process-instance record holds the peer's process and records
// that path, the record's kept spelling answers: a short (8.3) alias is
// expanded once for the life of the process, however often a service names
// the peer.
func (p *Peer) canonicalImagePath(path string) string {
	if p != nil && p.image != nil && filepath.Clean(p.image.recordPath()) == path {
		return p.image.keptSpelling().of(path, p.image.fileKey)
	}
	return CanonicalProgramPath(path)
}
