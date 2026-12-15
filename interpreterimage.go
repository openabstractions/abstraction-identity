package identity

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

// imageFormat is an executable format an image marker row reads.
type imageFormat uint8

const (
	formatPE imageFormat = 1 << iota
	formatELF
	formatMachO
	formatAll = formatPE | formatELF | formatMachO
)

// markerSource is the part of an image an image marker row reads.
type markerSource uint8

const (
	// markerVersionField is a string field of the image's own version
	// resource, read only for a file whose signature is not trusted. Its
	// value counts when the reviewed name list names it, on either section
	// (scriptHostFileName).
	markerVersionField markerSource = iota
	// markerSymbol is a symbol name the image imports or exports.
	markerSymbol
)

// imageMarkerRow is one row of the image marker table: the formats it reads,
// where in the image, the marker and the evidence word it gives.
type imageMarkerRow struct {
	formats  imageFormat
	source   markerSource
	marker   string
	evidence string
}

// imageMarkerTable is the reviewed image marker table: content evidence that
// a program image runs foreign code, read whatever the file is called. Every
// row only restricts: a row adds SharedInterpreter or RunsForeignCode and
// never removes either, and a trusted signature naming a program off the
// reviewed list is never overruled by a version field. Each row ships with a
// positive and negative fixtures (interpreterimage_test.go). The symbols are
// the entry points an interpreter's command line calls and an embedding
// application does not: CPython's Py_BytesMain (3.8 and later), Py_Main and
// Py_RunMain, Perl's perl_parse and Ruby's ruby_run_node. python.exe on
// Windows imports Py_Main from python3X.dll; Linux distributions' python3
// exports Py_BytesMain; the macOS framework's python3 imports _Py_BytesMain,
// read without Mach-O's leading underscore.
var imageMarkerTable = []imageMarkerRow{
	{formatPE, markerVersionField, "OriginalFilename", ForeignCodeSharedInterpreter},
	{formatPE, markerVersionField, "InternalName", ForeignCodeSharedInterpreter},
	{formatAll, markerSymbol, "Py_BytesMain", ForeignCodeInterpreterImage},
	{formatAll, markerSymbol, "Py_Main", ForeignCodeInterpreterImage},
	{formatAll, markerSymbol, "Py_RunMain", ForeignCodeInterpreterImage},
	{formatAll, markerSymbol, "perl_parse", ForeignCodeInterpreterImage},
	{formatAll, markerSymbol, "ruby_run_node", ForeignCodeInterpreterImage},
}

// Bounds of the symbol reads: the import descriptors, the thunks and export
// names, and the bytes of one name read. A name longer than maxSymbolName is
// no table symbol.
const (
	maxImportModules = 1024
	maxImageSymbols  = 1 << 16
	maxSymbolName    = 64
	maxSymbolTable   = 64 << 20
	symbolChunk      = 512
)

// versionFieldName is the value of the first version-field row of the image
// marker table that the reviewed name list names, preferring any name other
// than Bun's own, so that only an image whose every listed field is Bun's
// reads as named by Bun (bunNamed). It is "" when no field is listed or the
// image carries no version resource. r is the image file.
func versionFieldName(r io.ReaderAt) string {
	version, err := readVersionResource(r)
	if err != nil {
		return ""
	}
	name := ""
	for _, row := range imageMarkerTable {
		if row.source != markerVersionField {
			continue
		}
		value := version.field(row.marker)
		if !scriptHostFileName(value) {
			continue
		}
		if name == "" || bunFileName(name) {
			name = value
		}
	}
	return name
}

// field is the version resource field the image marker table names.
func (v imageVersion) field(name string) string {
	switch name {
	case "OriginalFilename":
		return v.originalName
	case "InternalName":
		return v.internalName
	}
	return ""
}

// scriptHostFileName reports whether a name is on either section of the
// reviewed list by the stems SharedInterpreterFileName reads, so a resource's
// "python.exe", "PowerShell.EXE" and "pwsh.dll" all read.
func scriptHostFileName(name string) bool {
	return SharedInterpreterFileName(name) || sharedClientFileName(name)
}

// interpreterSymbol returns the evidence of the first symbol row of the image
// marker table that the image imports or exports, or "". It reads a PE
// image's import descriptors, thunks and export names, an ELF image's
// dynamic symbols and a Mach-O image's symbol table, each bounded; an image
// that does not parse carries none.
func interpreterSymbol(r io.ReaderAt, size int64) string {
	evidence := ""
	match := func(format imageFormat) func(string) bool {
		return func(name string) bool {
			for _, row := range imageMarkerTable {
				if row.source == markerSymbol && row.formats&format != 0 && row.marker == name {
					evidence = row.evidence
					return true
				}
			}
			return false
		}
	}
	if img, err := readImageLayout(r); err == nil {
		if img.importNames(match(formatPE)) || img.exportNames(match(formatPE)) {
			return evidence
		}
		return ""
	}
	if elfSymbols(r, size, match(formatELF)) {
		return evidence
	}
	machoMatch := match(formatMachO)
	for _, f := range machoFiles(r, size) {
		if f.Symtab == nil {
			continue
		}
		for _, sym := range f.Symtab.Syms {
			if machoMatch(strings.TrimPrefix(sym.Name, "_")) {
				return evidence
			}
		}
	}
	return ""
}

// readUpTo reads up to n bytes at an image RVA from the section holding it,
// fewer when the section's file bytes end first.
func (img imageLayout) readUpTo(rva uint32, n int) ([]byte, error) {
	for _, s := range img.sections {
		end := uint64(s.virtualAddress) + uint64(s.rawSize)
		if rva < s.virtualAddress || uint64(rva) >= end {
			continue
		}
		n = int(min(uint64(n), end-uint64(rva)))
		return readAt(img.r, int64(s.rawOffset)+int64(rva-s.virtualAddress), n)
	}
	return nil, errors.New("the RVA is not in the file")
}

// cString reads the NUL-terminated name at rva, at most maxSymbolName bytes.
func (img imageLayout) cString(rva uint32) (string, bool) {
	raw, err := img.readUpTo(rva, maxSymbolName+1)
	if err != nil {
		return "", false
	}
	i := bytes.IndexByte(raw, 0)
	if i < 0 {
		return "", false
	}
	return string(raw[:i]), true
}

// importNames calls visit with each function name the image imports by name,
// until visit returns true, and reports whether it did. It reads at most
// maxImportModules descriptors and maxImageSymbols thunks.
func (img imageLayout) importNames(visit func(string) bool) bool {
	if img.importRVA == 0 {
		return false
	}
	width := 4
	if img.pe64 {
		width = 8
	}
	budget := maxImageSymbols
	for i := 0; i < maxImportModules && budget > 0; i++ {
		d, err := img.read(img.importRVA+uint32(i*20), 20)
		if err != nil {
			return false
		}
		lookup, module, bound := binary.LittleEndian.Uint32(d), binary.LittleEndian.Uint32(d[12:]), binary.LittleEndian.Uint32(d[16:])
		if lookup == 0 && module == 0 && bound == 0 {
			return false
		}
		if lookup == 0 {
			lookup = bound
		}
	module:
		for at := lookup; budget > 0; {
			raw, err := img.readUpTo(at, min(budget, symbolChunk)*width)
			if err != nil || len(raw) < width {
				break
			}
			for off := 0; off+width <= len(raw); off += width {
				budget--
				var thunk, ordinal uint64
				if width == 8 {
					thunk, ordinal = binary.LittleEndian.Uint64(raw[off:]), 1<<63
				} else {
					thunk, ordinal = uint64(binary.LittleEndian.Uint32(raw[off:])), 1<<31
				}
				if thunk == 0 {
					break module
				}
				if thunk&ordinal == 0 {
					if name, ok := img.cString(uint32(thunk&0x7fffffff) + 2); ok && visit(name) {
						return true
					}
				}
				if budget == 0 {
					break module
				}
			}
			at += uint32(len(raw) / width * width)
		}
	}
	return false
}

// exportNames calls visit with each name the image exports, at most
// maxImageSymbols, until visit returns true, and reports whether it did.
func (img imageLayout) exportNames(visit func(string) bool) bool {
	if img.exportRVA == 0 {
		return false
	}
	d, err := img.read(img.exportRVA, 40)
	if err != nil {
		return false
	}
	count := int(min(binary.LittleEndian.Uint32(d[24:]), maxImageSymbols))
	names := binary.LittleEndian.Uint32(d[32:])
	for i := 0; i < count; {
		raw, err := img.readUpTo(names+uint32(i*4), min(count-i, symbolChunk)*4)
		if err != nil || len(raw) < 4 {
			return false
		}
		for off := 0; off+4 <= len(raw); off += 4 {
			if name, ok := img.cString(binary.LittleEndian.Uint32(raw[off:])); ok && visit(name) {
				return true
			}
		}
		i += len(raw) / 4
	}
	return false
}

// maxELFSections bounds the section header table elfSymbols reads.
const maxELFSections = 4096

// elfSection is the part of an ELF section header elfSymbols reads.
type elfSection struct {
	kind         elf.SectionType
	flags        uint64
	offset, size uint64
	link         uint32
}

// elfSymbols calls visit with each dynamic symbol name of an ELF image, its
// imports and exports, until visit returns true, and reports whether it did.
// It reads the ELF header, the section header table (at most
// maxELFSections), and the raw bytes of the dynamic symbol table and its
// string table, each at most maxSymbolTable. A compressed section
// (SHF_COMPRESSED) is never inflated: such a table carries no evidence. The
// image is parsed here rather than by debug/elf, whose NewFile and
// DynamicSymbols inflate compressed sections to the size their header
// claims and read the symbol version sections unbounded.
func elfSymbols(r io.ReaderAt, size int64, visit func(string) bool) bool {
	ident, err := readAt(r, 0, 64)
	if err != nil || string(ident[:4]) != elf.ELFMAG {
		return false
	}
	var order binary.ByteOrder
	switch elf.Data(ident[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return false
	}
	var is64 bool
	var shoff uint64
	var shentsize, shnum uint16
	switch elf.Class(ident[elf.EI_CLASS]) {
	case elf.ELFCLASS64:
		is64 = true
		shoff, shentsize, shnum = order.Uint64(ident[0x28:]), order.Uint16(ident[0x3a:]), order.Uint16(ident[0x3c:])
	case elf.ELFCLASS32:
		shoff, shentsize, shnum = uint64(order.Uint32(ident[0x20:])), order.Uint16(ident[0x2e:]), order.Uint16(ident[0x30:])
	default:
		return false
	}
	want := uint16(40)
	if is64 {
		want = 64
	}
	if shnum == 0 || shnum > maxELFSections || shentsize != want || shoff >= uint64(size) {
		return false
	}
	table, err := readAt(r, int64(shoff), int(shnum)*int(shentsize))
	if err != nil {
		return false
	}
	sections := make([]elfSection, shnum)
	for i := range sections {
		h := table[i*int(shentsize):]
		if is64 {
			sections[i] = elfSection{kind: elf.SectionType(order.Uint32(h[4:])), flags: order.Uint64(h[8:]),
				offset: order.Uint64(h[24:]), size: order.Uint64(h[32:]), link: order.Uint32(h[40:])}
		} else {
			sections[i] = elfSection{kind: elf.SectionType(order.Uint32(h[4:])), flags: uint64(order.Uint32(h[8:])),
				offset: uint64(order.Uint32(h[16:])), size: uint64(order.Uint32(h[20:])), link: order.Uint32(h[24:])}
		}
	}
	read := func(s elfSection) ([]byte, bool) {
		if s.flags&uint64(elf.SHF_COMPRESSED) != 0 || s.size > maxSymbolTable || s.offset+s.size > uint64(size) {
			return nil, false
		}
		data, err := readAt(r, int64(s.offset), int(s.size))
		return data, err == nil
	}
	entry := 16
	if is64 {
		entry = 24
	}
	for _, s := range sections {
		if s.kind != elf.SHT_DYNSYM || int(s.link) >= len(sections) {
			continue
		}
		symbols, ok := read(s)
		if !ok {
			return false
		}
		strtab, ok := read(sections[s.link])
		if !ok {
			return false
		}
		for at := entry; at+entry <= len(symbols); at += entry {
			name := int(order.Uint32(symbols[at:]))
			if name >= len(strtab) {
				continue
			}
			rest := strtab[name:min(len(strtab), name+maxSymbolName+1)]
			if end := bytes.IndexByte(rest, 0); end >= 0 && visit(string(rest[:end])) {
				return true
			}
		}
	}
	return false
}
