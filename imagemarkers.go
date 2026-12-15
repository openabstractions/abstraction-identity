package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/openabstractions/abstraction-identity/fileid"
	"github.com/openabstractions/abstraction-identity/go/recordfile"
)

// The markers a program image carries when its publisher's code can be made
// to run someone else's (TD83, security-5). Each needle is kept reversed in
// this source and turned around at start, so no program that links this
// package carries the forward bytes and reads as marked itself.
var (
	// electronSentinel precedes Electron's fuse wire: one version byte (1),
	// one length byte, then one byte per fuse, RunAsNode first; '0' is off
	// and 'r' removed (electron/fuses src/constants.ts and config.ts).
	electronSentinel = reversed("Xst9BaZBXHmKNWQjbbP697zNndGKp7Ld")
	// bunTrailer ends a Bun standalone executable's module graph
	// (oven-sh/bun src/StandaloneModuleGraph.zig, bun-v1.3.9).
	bunTrailer = reversed("\n---- !nuB ----\n")
	// bunBeBun is the environment variable a Bun runtime honours since
	// 1.2.16: with it set, a standalone executable runs as the bun CLI and
	// runs any script (https://bun.com/docs/bundler/executables). A runtime
	// that reads it carries its name.
	bunBeBun = reversed("NUB_EB_NUB")
)

func reversed(s string) []byte {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

// The macOS entitlements that let code from outside the signed image run in
// the program (Hardened Runtime; security-5, TD88).
var foreignCodeEntitlements = []string{
	"com.apple.security.cs.allow-dyld-environment-variables",
	"com.apple.security.cs.disable-library-validation",
	"com.apple.security.get-task-allow",
}

// Evidence words for Code.ForeignCode.
const (
	// ForeignCodeSharedInterpreter: the program is a shared interpreter.
	ForeignCodeSharedInterpreter = "shared-interpreter"
	// ForeignCodeAppInterpreter: the program is an application's own
	// interpreter copy: a program the name tables or its signature name that
	// sits beside its own pyvenv.cfg whose home is another folder. P-J10's
	// host-kit marker joins this evidence when P-J10 lands.
	ForeignCodeAppInterpreter = "app-interpreter"
	// ForeignCodeElectronRunAsNode: Electron's RunAsNode fuse is on.
	ForeignCodeElectronRunAsNode = "electron-run-as-node"
	// ForeignCodeBunBeBun: a Bun standalone executable whose runtime honours
	// the variable that makes it the bun CLI.
	ForeignCodeBunBeBun = "bun-be-bun"
	// ForeignCodeEntitlementPrefix precedes the macOS entitlement named.
	ForeignCodeEntitlementPrefix = "macos-entitlement:"
	// ForeignCodeInterpreterImage: the image imports or exports an
	// interpreter's command-line entry point, a symbol row of the image
	// marker table (interpreterimage.go).
	ForeignCodeInterpreterImage = "interpreter-image"
)

// ImageForeignCode reads a program image for the markers that make it run
// foreign code and returns the evidence word, or "" for none: Electron's
// fuse wire with RunAsNode on, a Bun standalone executable (the .bun PE
// section, the __BUN Mach-O segment or the trailer at the end of the file)
// whose runtime honours BUN_BE_BUN, a Mach-O code signature whose
// entitlements allow foreign code, and an imported or exported symbol on the
// image marker table (interpreter-image). It reads r as one file of size
// bytes, of any size, as a stream in small pieces.
func ImageForeignCode(r io.ReaderAt, size int64) (string, error) {
	if size < 0 {
		return "", fmt.Errorf("an image of %d bytes is not scanned", size)
	}
	if entitlement := machoEntitlement(r, size); entitlement != "" {
		return ForeignCodeEntitlementPrefix + entitlement, nil
	}
	runAsNode, honoured, err := scanImage(r, size)
	if err != nil {
		return "", err
	}
	if runAsNode {
		return ForeignCodeElectronRunAsNode, nil
	}
	if honoured && bunStandalone(r, size) {
		return ForeignCodeBunBeBun, nil
	}
	// The symbol tables are read in many small pieces: read each block of
	// the file once.
	return interpreterSymbol(&blockReader{r: r, size: size}, size), nil
}

// imageBlock is the piece blockReader reads, and maxImageBlocks how many it
// keeps before it starts over.
const (
	imageBlock     = 64 << 10
	maxImageBlocks = 256
)

// blockReader reads r, a file of size bytes, in aligned blocks of
// imageBlock bytes and keeps the blocks it read, so many small reads near
// one another cost one read of the file per block. A read of four blocks or
// more goes to r as it is.
type blockReader struct {
	r      io.ReaderAt
	size   int64
	blocks map[int64][]byte
}

func (b *blockReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("a read at %d is before the file", off)
	}
	n := 0
	for n < len(p) {
		at := off + int64(n)
		if at >= b.size {
			return n, io.EOF
		}
		start := at / imageBlock * imageBlock
		block, ok := b.blocks[start]
		if !ok {
			if len(p)-n >= 4*imageBlock {
				m, err := b.r.ReadAt(p[n:], at)
				return n + m, err
			}
			block = make([]byte, min(imageBlock, b.size-start))
			if m, err := b.r.ReadAt(block, start); m < len(block) {
				if err == nil || errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return n, err
			}
			if b.blocks == nil || len(b.blocks) >= maxImageBlocks {
				b.blocks = map[int64][]byte{}
			}
			b.blocks[start] = block
		}
		n += copy(p[n:], block[at-start:])
	}
	return n, nil
}

// hashingReader is r with a SHA-256 of the file's bytes from its start,
// taken from the reads made through it: each read that reaches past the
// bytes hashed so far, and starts at or before their end, adds the bytes
// that follow them. The hash runs on its own goroutine beside the reads.
// digest ends it.
type hashingReader struct {
	r    io.ReaderAt
	next int64
	work chan []byte
	free chan []byte
	sum  chan []byte
}

func newHashingReader(r io.ReaderAt) *hashingReader {
	h := &hashingReader{r: r, work: make(chan []byte, 2), free: make(chan []byte, 4), sum: make(chan []byte, 1)}
	go func() {
		hash := sha256.New()
		for b := range h.work {
			hash.Write(b)
			select {
			case h.free <- b:
			default:
			}
		}
		h.sum <- hash.Sum(nil)
	}()
	return h
}

func (h *hashingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := h.r.ReadAt(p, off)
	if end := off + int64(n); off <= h.next && end > h.next {
		need := int(end - h.next)
		var b []byte
		select {
		case b = <-h.free:
		default:
		}
		if cap(b) < need {
			b = make([]byte, need)
		}
		b = b[:need]
		copy(b, p[h.next-off:n])
		h.work <- b
		h.next = end
	}
	return n, err
}

// digest ends the hash and answers it, in lower-case hex, with the number
// of bytes from the file's start it covers.
func (h *hashingReader) digest() (string, int64) {
	close(h.work)
	return hex.EncodeToString(<-h.sum), h.next
}

// scanImage reads the whole image once for Electron's fuse wire and the
// BUN_BE_BUN name. RunAsNode reads on for any fuse byte other than '0' and
// 'r', so an unknown state fails closed.
func scanImage(r io.ReaderAt, size int64) (runAsNode, honoured bool, err error) {
	const chunk = 4 << 20
	keep := len(electronSentinel) + 3
	buf := make([]byte, 0, chunk+keep)
	for off := int64(0); off < size; {
		n := int64(chunk)
		if size-off < n {
			n = size - off
		}
		start := len(buf)
		buf = buf[:start+int(n)]
		if _, err := r.ReadAt(buf[start:], off); err != nil && !errors.Is(err, io.EOF) {
			return false, false, err
		}
		off += n
		last := off >= size
		if bytes.Contains(buf, bunBeBun) {
			honoured = true
		}
		for rest := buf; ; {
			i := bytes.Index(rest, electronSentinel)
			if i < 0 {
				break
			}
			wire := rest[i+len(electronSentinel):]
			if len(wire) < 3 {
				if !last {
					break // the next chunk carries the wire
				}
			} else if wire[0] == 1 && wire[1] >= 1 && wire[2] != '0' && wire[2] != 'r' {
				runAsNode = true
			}
			rest = rest[i+1:]
		}
		if runAsNode && honoured || last {
			break
		}
		// The next chunk starts with this one's last bytes, so a needle or a
		// fuse wire across the boundary is read whole there.
		if len(buf) > keep {
			buf = append(buf[:0], buf[len(buf)-keep:]...)
		}
	}
	return runAsNode, honoured, nil
}

// bunStandalone reports whether the image carries a Bun standalone module
// graph: a .bun PE section or __BUN Mach-O segment whose declared data (a
// little-endian u64 length, then the data) ends with the trailer, or, the
// Linux layout, the trailer followed by an eight-byte total at the end of
// the file.
func bunStandalone(r io.ReaderAt, size int64) bool {
	if f, err := pe.NewFile(io.NewSectionReader(r, 0, size)); err == nil {
		if s := f.Section(".bun"); s != nil && blobEndsWithTrailer(s, int64(s.Size)) {
			return true
		}
	}
	for _, f := range machoFiles(r, size) {
		if seg := f.Segment("__BUN"); seg != nil {
			if blobEndsWithTrailer(seg, int64(seg.Filesz)) {
				return true
			}
		}
	}
	if size >= int64(len(bunTrailer))+8 {
		tail := make([]byte, len(bunTrailer)+8)
		if _, err := r.ReadAt(tail, size-int64(len(tail))); err == nil && bytes.Equal(tail[:len(bunTrailer)], bunTrailer) {
			return true
		}
	}
	return false
}

// blobEndsWithTrailer reads a length-prefixed blob and reports whether its
// declared data ends with the Bun trailer.
func blobEndsWithTrailer(r io.ReaderAt, size int64) bool {
	var head [8]byte
	if size < 8 {
		return false
	}
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return false
	}
	n := binary.LittleEndian.Uint64(head[:])
	if n < uint64(len(bunTrailer)) || n > uint64(size-8) {
		return false
	}
	end := make([]byte, len(bunTrailer))
	if _, err := r.ReadAt(end, 8+int64(n)-int64(len(end))); err != nil {
		return false
	}
	return bytes.Equal(end, bunTrailer)
}

// machoFiles is the image as Mach-O files: one for a thin image, one per
// architecture for a universal one, none otherwise.
func machoFiles(r io.ReaderAt, size int64) []*macho.File {
	sr := io.NewSectionReader(r, 0, size)
	if f, err := macho.NewFile(sr); err == nil {
		return []*macho.File{f}
	}
	fat, err := macho.NewFatFile(sr)
	if err != nil {
		return nil
	}
	var out []*macho.File
	for _, arch := range fat.Arches {
		out = append(out, arch.File)
	}
	return out
}

// Mach-O code signature constants (Apple's cs_blobs.h).
const (
	loadCodeSignature   = 0x1d
	csMagicSuperBlob    = 0xfade0cc0
	csMagicEntitlements = 0xfade7171
	maxSignatureBytes   = 16 << 20
)

// machoEntitlement returns the first foreign-code entitlement the image's
// code signature grants with <true/>, or "". The entitlements are read from
// the embedded signature's XML blob; a signature the platform would refuse
// still names what it asks for, so a forged blob only marks its own image.
func machoEntitlement(r io.ReaderAt, size int64) string {
	for _, f := range machoFiles(r, size) {
		for _, load := range f.Loads {
			raw := load.Raw()
			if len(raw) < 16 || f.ByteOrder.Uint32(raw[0:4]) != loadCodeSignature {
				continue
			}
			off, n := int64(f.ByteOrder.Uint32(raw[8:12])), int64(f.ByteOrder.Uint32(raw[12:16]))
			if n < 12 || n > maxSignatureBytes {
				continue
			}
			base := machoBase(f, r, size)
			blob := make([]byte, n)
			if _, err := r.ReadAt(blob, base+off); err != nil {
				continue
			}
			if name := entitlementIn(blob); name != "" {
				return name
			}
		}
	}
	return ""
}

// machoBase is where f starts within the file: zero for a thin image, the
// architecture's offset in a universal one.
func machoBase(f *macho.File, r io.ReaderAt, size int64) int64 {
	fat, err := macho.NewFatFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return 0
	}
	for _, arch := range fat.Arches {
		if arch.File.Cpu == f.Cpu && arch.File.SubCpu == f.SubCpu {
			return int64(arch.Offset)
		}
	}
	return 0
}

// entitlementIn reads a code signature super blob, big-endian, and returns
// the first foreign-code entitlement its XML entitlements blob sets true.
func entitlementIn(sig []byte) string {
	be := binary.BigEndian
	if len(sig) < 12 || be.Uint32(sig) != csMagicSuperBlob {
		return ""
	}
	count := int(be.Uint32(sig[8:12]))
	for i := 0; i < count && 12+8*i+8 <= len(sig); i++ {
		off := int(be.Uint32(sig[12+8*i+4:]))
		if off < 0 || off+8 > len(sig) || be.Uint32(sig[off:]) != csMagicEntitlements {
			continue
		}
		n := int(be.Uint32(sig[off+4:]))
		if n < 8 || off+n > len(sig) {
			continue
		}
		xml := sig[off+8 : off+n]
		for _, name := range foreignCodeEntitlements {
			if entitlementTrue(xml, name) {
				return name
			}
		}
	}
	return ""
}

// entitlementTrue reports whether the plist sets the key true.
func entitlementTrue(xml []byte, name string) bool {
	key := []byte("<key>" + name + "</key>")
	for rest := xml; ; {
		i := bytes.Index(rest, key)
		if i < 0 {
			return false
		}
		rest = rest[i+len(key):]
		if bytes.HasPrefix(bytes.TrimLeft(rest, " \t\r\n"), []byte("<true/>")) {
			return true
		}
	}
}

// foreignImages caches the marker evidence of a program file by its stamp,
// so a large image is read once.
var foreignImages fileCache[string]

// imageForeignCodeFile reads the marker evidence of the program file at
// program, waiting for its scan. A path that is relative or refused by
// LocalPath, a missing file and a file that is not regular are no evidence.
// A read that failed is no evidence here and is not remembered;
// ReadClassification tells it apart. The evidence is remembered only when
// the file's stamp after the read is the stamp before it. The file is held
// through the signature opener, which excludes writers while the image is
// read.
func imageForeignCodeFile(program string) string {
	evidence, _ := imageForeignCodeRead(program)
	return evidence
}

// ErrClassificationNotRead is a program image whose markers could not be
// read now: the file is there and its bytes or metadata did not read, as
// when an updater or a scanner holds it, or its scan has not finished. Its
// classification is unknown: it reads neither as running foreign code nor
// as running none.
var ErrClassificationNotRead = errors.New("identity: the program image's markers could not be read")

// imageMarkerScan is ImageForeignCode; tests replace it.
var imageMarkerScan = ImageForeignCode

// markerReadFails, set only by IdentityTestFailMarkerRead, fails a marker
// read of a program it names.
var markerReadFails atomic.Pointer[func(program string) error]

// imageForeignCodeRead is imageForeignCodeFile with ok true only when the
// image was read, or its evidence is remembered.
func imageForeignCodeRead(program string) (string, bool) {
	evidence, read, _ := imageMarkers(program)
	return evidence, read
}

// imageMarkers reads the marker evidence of the program file at program,
// waiting for its scan: read is true when the image was read or its
// evidence is remembered, and err is ErrClassificationNotRead, with the
// operation's error, for a file that is there and did not read. No evidence
// answers "", false and nil.
func imageMarkers(program string) (evidence string, read bool, err error) {
	evidence, read, scan, err := startMarkerScan(program)
	if scan == nil {
		return evidence, read, err
	}
	<-scan.done
	return scan.result()
}

// errImageReplaced ends a scan whose file the path no longer names: an
// updater renamed, replaced or deleted it, as the scan's handle allows.
var errImageReplaced = errors.New("the program file was replaced while it was read")

// replacedCheck is how far a scan reads between two looks at the path.
const replacedCheck = 4 << 20

// replacedReader reads the scan's held file and ends the scan once the file
// at the path is another one: its result would name bytes the path no
// longer holds. The held file's own bytes keep their result only by their
// stamp (foreignImages.keep).
type replacedReader struct {
	f       *os.File
	program string
	stamp   string
	checked int64
	looked  bool
	gone    bool
}

func (r *replacedReader) ReadAt(p []byte, off int64) (int, error) {
	if !r.looked || off >= r.checked+replacedCheck || off < r.checked {
		r.looked, r.checked = true, off
		r.replaced()
	}
	if r.gone {
		return 0, errImageReplaced
	}
	n, err := r.f.ReadAt(p, off)
	scanReads.Add(1)
	scanBytes.Add(int64(n))
	return n, err
}

// scanReads and scanBytes count the reads of image files the scans made and
// the bytes they returned; tests read them.
var scanReads, scanBytes atomic.Int64

// replaced reports, and remembers, that the path names another file than
// the one read, or none.
func (r *replacedReader) replaced() bool {
	if !r.gone {
		if now, ok := pathStamp(r.program); ok && now != r.stamp {
			r.gone = true
		} else if _, err := os.Lstat(r.program); errors.Is(err, fs.ErrNotExist) {
			r.gone = true
		}
	}
	return r.gone
}

// markerScan is one scan of an image, by its stamp. done closes when it
// ends.
type markerScan struct {
	done     chan struct{}
	evidence string
	err      error
}

func (s *markerScan) result() (string, bool, error) {
	if s.err != nil {
		return "", false, fmt.Errorf("%w: scan: %w", ErrClassificationNotRead, s.err)
	}
	return s.evidence, true, nil
}

// markerScans are the scans running now, by file stamp: a caller that finds
// one waits for it instead of reading the image again.
var markerScans struct {
	sync.Mutex
	running map[string]*markerScan
}

// startMarkerScan answers the kept evidence of program's image, no
// evidence, or the error of an image that did not open; otherwise it joins
// the scan of the image running now or starts one, which reads the held
// file to its end, keeps its evidence for the unchanged file and closes the
// file. A scan goes on when its callers stop waiting.
func startMarkerScan(program string) (evidence string, read bool, scan *markerScan, err error) {
	if evidence, ok := foreignImages.lookup(program); ok {
		return evidence, true, nil, nil
	}
	if !filepath.IsAbs(program) || fileid.OlderPath(program) != nil {
		return "", false, nil, nil
	}
	f, err := openHeldProgram(program)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil, nil
	}
	if err != nil {
		return "", false, nil, fmt.Errorf("%w: open: %w", ErrClassificationNotRead, err)
	}
	stamp, info, err := fileStamp(f)
	if err != nil {
		f.Close()
		return "", false, nil, fmt.Errorf("%w: stamp: %w", ErrClassificationNotRead, err)
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return "", false, nil, nil
	}
	if evidence, ok := foreignImages.get(stamp); ok {
		f.Close()
		return evidence, true, nil, nil
	}
	if fails := markerReadFails.Load(); fails != nil {
		if err := (*fails)(program); err != nil {
			f.Close()
			return "", false, nil, fmt.Errorf("%w: scan: %w", ErrClassificationNotRead, err)
		}
	}
	markerScans.Lock()
	defer markerScans.Unlock()
	if running, ok := markerScans.running[stamp]; ok {
		f.Close()
		return "", false, running, nil
	}
	if markerScans.running == nil {
		markerScans.running = map[string]*markerScan{}
	}
	scan = &markerScan{done: make(chan struct{})}
	markerScans.running[stamp] = scan
	go func() {
		// The signature names ClassifyProgram reads for the file are read
		// beside the scan, and the scan's one pass over the bytes also
		// gives their digest (HoldContent.Digest) where a hold keeps one.
		var names sync.WaitGroup
		names.Go(func() { programFileNames(program) })
		held := HoldContent(f)
		reader := &replacedReader{f: f, program: program, stamp: stamp}
		var hashing *hashingReader
		var scanned io.ReaderAt = reader
		if held.stamp != "" {
			hashing = newHashingReader(reader)
			scanned = hashing
		}
		evidence, err := imageMarkerScan(scanned, info.Size())
		if hashing != nil {
			if sum, n := hashing.digest(); err == nil && n == info.Size() && !reader.gone {
				held.keep(sum, n)
			}
		}
		held.Close()
		names.Wait()
		if err == nil {
			// The result names the bytes read, kept by their stamp; a path
			// that names another file by now is read again.
			foreignImages.keep(f, stamp, evidence)
			if reader.replaced() {
				err = errImageReplaced
			}
		}
		f.Close()
		scan.evidence, scan.err = evidence, err
		markerScans.Lock()
		delete(markerScans.running, stamp)
		markerScans.Unlock()
		close(scan.done)
	}()
	return "", false, scan, nil
}

// ReadClassification reads the image markers ClassifyProgram reads for the
// program file at program, kept per unchanged file (its stamp), so a later
// ClassifyProgram of the same file answers from that reading. An image of
// any size is read, as a stream in small pieces. A file another process
// holds for a moment, as an updater or a scanner does, is opened again until
// ctx ends (recordfile.RetryHeld); a ctx that never ends gets one try, which
// waits for its scan. The scan's handle lets the program's own updater
// rename, replace or delete the file; a scan whose file was replaced ends,
// and the new file is read. It answers ErrClassificationNotRead when no reading
// succeeded within ctx, and a scan still running then goes on, so the next
// check finds its result: the caller holds its decision. A path that names
// no local regular file is no evidence and answers nil.
func ReadClassification(ctx context.Context, program string) error {
	return recordfile.RetryHeld(ctx, program, func() error {
		for {
			_, _, scan, err := startMarkerScan(program)
			if scan == nil {
				return err
			}
			select {
			case <-scan.done:
				if _, _, err = scan.result(); errors.Is(err, errImageReplaced) {
					// The file under the scan was replaced: read the new one.
					continue
				}
				return err
			case <-ctx.Done():
				return fmt.Errorf("%w: its scan has not finished: %w", ErrClassificationNotRead, ctx.Err())
			}
		}
	})
}

// KeptClassification answers nil when the classification of the program
// file at program reads at once: its reading is kept for the unchanged file,
// or the path is no evidence. Otherwise it starts the image's scan when none
// runs, without waiting for it, and answers ErrClassificationNotRead. A
// caller that holds a lock reads it here.
func KeptClassification(program string) error {
	_, _, scan, err := startMarkerScan(program)
	if err != nil {
		return err
	}
	if scan != nil {
		select {
		case <-scan.done:
			_, _, err = scan.result()
			return err
		default:
			return fmt.Errorf("%w: its scan has not finished", ErrClassificationNotRead)
		}
	}
	return nil
}
