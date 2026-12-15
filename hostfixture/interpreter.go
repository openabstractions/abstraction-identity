package hostfixture

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// InstalledPython returns the real image of the CPython interpreter installed here,
// the file sys.executable names with links resolved, and false when none
// runs. On Windows it asks the py launcher, then python; elsewhere python3.
// macOS's /usr/bin/python3 is a launcher, so the interpreter answers for
// itself.
func InstalledPython() (string, bool) {
	candidates := [][]string{{"python3"}}
	if runtime.GOOS == "windows" {
		candidates = [][]string{{"py", "-3"}, {"python"}}
	}
	for _, c := range candidates {
		exe, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		out, err := exec.Command(exe, append(c[1:], "-c", "import os,sys;print(os.path.realpath(sys.executable))")...).Output()
		if err != nil {
			continue
		}
		path := strings.TrimSpace(string(out))
		// A macOS framework build's bin/python3.N is a launcher that execs
		// the framework's Python.app; that image is the interpreter a
		// running process shows, and the one a copy must be made of.
		// Only a macOS framework install has this file.
		app := filepath.Join(filepath.Dir(filepath.Dir(path)), "Resources", "Python.app", "Contents", "MacOS", "Python")
		if info, err := os.Stat(app); err == nil && info.Mode().IsRegular() {
			path = app
		}
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, true
		}
	}
	return "", false
}

// PE data directory entries UnsignedCopy edits.
const (
	resourceDirectory    = 2
	certificateDirectory = 4
)

// UnsignedCopy writes the program image at source to dir/name as a person or
// a script copying an interpreter could: a PE image loses its Authenticode
// certificate table, the attribute certificate directory entry cleared and
// the table cut from the end of the file, and with dropVersion its resource
// directory entry is cleared too, so it carries no version resource. Other
// images are copied unchanged. It returns the copy's path.
func UnsignedCopy(t testing.TB, source, dir, name string, dropVersion bool) string {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 0x40 && data[0] == 'M' && data[1] == 'Z' {
		data = stripPE(t, data, dropVersion)
	}
	return write(t, dir, name, data)
}

func stripPE(t testing.TB, data []byte, dropVersion bool) []byte {
	t.Helper()
	le := binary.LittleEndian
	optional := int(le.Uint32(data[0x3c:])) + 24
	var directories int
	switch le.Uint16(data[optional:]) {
	case 0x10b:
		directories = optional + 96
	case 0x20b:
		directories = optional + 112
	default:
		t.Fatalf("unexpected PE optional header")
	}
	entry := func(index int) []byte { return data[directories+index*8 : directories+index*8+8] }
	certificates := entry(certificateDirectory)
	offset, size := le.Uint32(certificates), le.Uint32(certificates[4:])
	if size != 0 && int(offset) <= len(data) {
		if int(offset)+int(size) >= len(data) {
			data = data[:offset]
		}
		clear(entry(certificateDirectory))
	}
	if dropVersion {
		clear(entry(resourceDirectory))
	}
	return data
}

// PythonBeside writes an unsigned copy of the Python image at python to
// dir/name (UnsignedCopy, dropVersion as given) with the libraries beside
// python copied next to it, so the copy runs as a child given PYTHONHOME. On
// Windows those are python3X.dll and the C runtime; elsewhere the image alone
// is copied.
func PythonBeside(t testing.TB, python, dir, name string, dropVersion bool) string {
	t.Helper()
	copyPath := UnsignedCopy(t, python, dir, name, dropVersion)
	if runtime.GOOS != "windows" {
		return copyPath
	}
	libraries, err := filepath.Glob(filepath.Join(filepath.Dir(python), "*.dll"))
	if err != nil {
		t.Fatal(err)
	}
	for _, library := range libraries {
		data, err := os.ReadFile(library)
		if err != nil {
			t.Fatal(err)
		}
		write(t, dir, filepath.Base(library), data)
	}
	return copyPath
}

// MachOImporting writes a synthetic 64-bit Mach-O executable image whose
// symbol table imports each named symbol from its first library, spelled as
// a linker spells a C symbol, with a leading underscore. It carries no
// segment: the image marker table reads the symbol table alone.
func MachOImporting(t testing.TB, dir, name string, symbols ...string) string {
	t.Helper()
	le := binary.LittleEndian
	strtab := []byte{' ', 0}
	var nlist []byte
	for _, symbol := range symbols {
		nlist = le.AppendUint32(nlist, uint32(len(strtab)))
		nlist = append(nlist, 0x01, 0)         // N_UNDF | N_EXT, no section
		nlist = le.AppendUint16(nlist, 0x0100) // library ordinal 1
		nlist = le.AppendUint64(nlist, 0)
		strtab = append(append(strtab, "_"+symbol...), 0)
	}
	const headSize, symtabSize = 32, 24
	symoff := uint32(headSize + symtabSize)
	stroff := symoff + uint32(len(nlist))
	image := le.AppendUint32(nil, 0xfeedfacf)
	image = le.AppendUint32(image, 0x0100000c) // arm64
	image = le.AppendUint32(image, 0)
	image = le.AppendUint32(image, 2) // MH_EXECUTE
	image = le.AppendUint32(image, 1)
	image = le.AppendUint32(image, symtabSize)
	image = le.AppendUint32(image, 0)
	image = le.AppendUint32(image, 0)
	image = le.AppendUint32(image, 0x2) // LC_SYMTAB
	image = le.AppendUint32(image, symtabSize)
	image = le.AppendUint32(image, symoff)
	image = le.AppendUint32(image, uint32(len(symbols)))
	image = le.AppendUint32(image, stroff)
	image = le.AppendUint32(image, uint32(len(strtab)))
	image = append(append(image, nlist...), strtab...)
	return write(t, dir, name, image)
}

// ELFImporting writes a synthetic 64-bit little-endian ELF image whose
// dynamic symbol table (.dynsym, with .dynstr) names each symbol, as a Linux
// python3 exports Py_BytesMain.
func ELFImporting(t testing.TB, dir, name string, symbols ...string) string {
	t.Helper()
	return write(t, dir, name, elfBytes(t, symbols, 0))
}

// ELFCompressedStrings writes ELFImporting's image with its .dynstr
// compressed (SHF_COMPRESSED, zlib): a small stream that inflates to
// inflated bytes, the size its compression header claims. A reader that
// inflates it allocates that much.
func ELFCompressedStrings(t testing.TB, dir, name string, inflated int, symbols ...string) string {
	t.Helper()
	return write(t, dir, name, elfBytes(t, symbols, inflated))
}

func elfBytes(t testing.TB, symbols []string, inflated int) []byte {
	t.Helper()
	le := binary.LittleEndian
	dynstr := []byte{0}
	dynsym := make([]byte, 24) // the null symbol
	for _, symbol := range symbols {
		dynsym = le.AppendUint32(dynsym, uint32(len(dynstr)))
		dynsym = append(dynsym, 0x12, 0) // STB_GLOBAL, STT_FUNC
		dynsym = le.AppendUint16(dynsym, 0)
		dynsym = le.AppendUint64(dynsym, 0)
		dynsym = le.AppendUint64(dynsym, 0)
		dynstr = append(append(dynstr, symbol...), 0)
	}
	var dynstrFlags uint64
	if inflated > 0 {
		var stream bytes.Buffer
		w := zlib.NewWriter(&stream)
		zeros := make([]byte, 1<<20)
		for left := inflated; left > 0; left -= len(zeros) {
			if _, err := w.Write(zeros[:min(left, len(zeros))]); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		chdr := le.AppendUint32(nil, 1) // ELFCOMPRESS_ZLIB
		chdr = le.AppendUint32(chdr, 0)
		chdr = le.AppendUint64(chdr, uint64(inflated))
		chdr = le.AppendUint64(chdr, 1)
		dynstr = append(chdr, stream.Bytes()...)
		dynstrFlags = 0x800 // SHF_COMPRESSED
	}
	shstrtab := []byte("\x00.dynstr\x00.dynsym\x00.shstrtab\x00")
	body := []byte{}
	place := func(data []byte) uint64 {
		at := uint64(64 + len(body))
		body = append(body, data...)
		for len(body)%8 != 0 {
			body = append(body, 0)
		}
		return at
	}
	strAt, symAt, shstrAt := place(dynstr), place(dynsym), place(shstrtab)
	shoff := uint64(64 + len(body))
	section := func(name, kind uint32, flags, offset, size uint64, link uint32, entsize uint64) []byte {
		h := le.AppendUint32(nil, name)
		h = le.AppendUint32(h, kind)
		h = le.AppendUint64(h, flags)
		h = le.AppendUint64(h, 0) // addr
		h = le.AppendUint64(h, offset)
		h = le.AppendUint64(h, size)
		h = le.AppendUint32(h, link)
		h = le.AppendUint32(h, 0)
		h = le.AppendUint64(h, 8)
		return le.AppendUint64(h, entsize)
	}
	headers := make([]byte, 64)
	headers = append(headers, section(1, 3, 0x2|dynstrFlags, strAt, uint64(len(dynstr)), 0, 0)...) // .dynstr
	headers = append(headers, section(9, 11, 0x2, symAt, uint64(len(dynsym)), 1, 24)...)           // .dynsym
	headers = append(headers, section(17, 3, 0, shstrAt, uint64(len(shstrtab)), 0, 0)...)          // .shstrtab
	head := []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	head = le.AppendUint16(head, 3)  // ET_DYN
	head = le.AppendUint16(head, 62) // EM_X86_64
	head = le.AppendUint32(head, 1)
	head = le.AppendUint64(head, 0) // entry
	head = le.AppendUint64(head, 0) // phoff
	head = le.AppendUint64(head, shoff)
	head = le.AppendUint32(head, 0)
	head = le.AppendUint16(head, 64) // ehsize
	head = le.AppendUint16(head, 0)
	head = le.AppendUint16(head, 0)
	head = le.AppendUint16(head, 64) // shentsize
	head = le.AppendUint16(head, 4)  // shnum
	head = le.AppendUint16(head, 3)  // shstrndx
	return append(append(head, body...), headers...)
}
