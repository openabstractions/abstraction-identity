package identity

import "os"

// HeldContent holds the bytes of a file the caller has open, so the facts
// read from it while held describe one content. On Windows it is a second
// handle to the file, by its file ID, that lets no one write the file while
// it is held. A file someone already holds for writing gets no such handle;
// its facts are read as before, and Digest keeps none.
type HeldContent struct {
	// stamp is the content's key, and "" when no digest of it is kept or
	// reused: on Windows the file ID and the change number of a last journal
	// record that closed the file. Unix keeps none.
	stamp   string
	still   func() bool
	release func()
	// image files a kept digest with the process-instance record's
	// fingerprints of the same content, where the platform keeps them.
	image func(digest string, size int64)
}

// HoldContent takes the hold on the file f holds. The caller closes it after
// its last read.
func HoldContent(f *os.File) *HeldContent {
	stamp, still, release, image := holdContent(f)
	return &HeldContent{stamp: stamp, still: still, release: release, image: image}
}

// Close ends the hold.
func (h *HeldContent) Close() {
	if h.release != nil {
		h.release()
	}
}

// Digest is read(): the SHA-256, in lower-case hex, and size of the held
// file, which read takes through the caller's handle. A digest read while
// the content's stamp held still is kept by that stamp in this process's
// memory, and a later hold of the same content answers from it without
// reading the bytes again. A file without a stamp is read every time, and a
// read that fails is not kept.
func (h *HeldContent) Digest(read func() (digest string, size int64, ok bool)) (string, int64, bool) {
	if h.stamp == "" {
		return read()
	}
	if kept, ok := heldDigests.get(h.stamp); ok {
		return kept.digest, kept.size, true
	}
	digest, size, ok := read()
	if ok {
		h.keep(digest, size)
	}
	return digest, size, ok
}

// keep files digest and size, read through any handle while h was held, by
// the content's stamp when that stamp still holds.
func (h *HeldContent) keep(digest string, size int64) {
	if h.stamp == "" || !h.still() {
		return
	}
	heldDigests.put(h.stamp, heldDigest{digest: digest, size: size})
	if h.image != nil {
		h.image(digest, size)
	}
}

type heldDigest struct {
	digest string
	size   int64
}

// heldDigests keeps HeldContent's digests by content stamp.
var heldDigests fileCache[heldDigest]
