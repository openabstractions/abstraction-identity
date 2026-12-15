package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ClassifyProgram returns code with the program's script-host facts set
// (ID-I1, TD83): SharedInterpreter, RunsForeignCode and the ForeignCode
// evidence. program is a subject program, a path or an msix:<family>; code
// is the evidence the caller holds about it, such as a peer's code binding,
// and its OriginalName counts only when Trusted. It reads, in order:
//   - an msix:<family> subject by the reviewed package families;
//   - the pyvenv.cfg Python reads for the program: a program that is the same
//     file as a file in its home is the shared interpreter, and so is one
//     whose config, home or file cannot be verified (SharedInterpreterVenv);
//   - the shared-interpreter name tables: the signed OriginalName in code, the
//     program's own file name after its 8.3 alias is resolved, and the program
//     file's own verified signature, read once per file identity, so a renamed
//     signed copy is named by its original file name. A file without a
//     trusted signature is named by the version-field rows of the image
//     marker table (interpreterimage.go): its version resource's
//     OriginalFilename or InternalName. A named program beside
//     its own pyvenv.cfg whose home is another folder is an application's own
//     interpreter copy, which runs foreign code and is no shared
//     interpreter. A program named as Bun itself (the trusted OriginalName
//     bun.exe, or the file name bun) that carries a Bun standalone module
//     graph is its application's own image; any other named program stays a
//     shared interpreter whatever graph it carries;
//   - the program image's markers (ImageForeignCode), the symbol rows of the
//     image marker table among them, read once per file stamp.
//
// A shared interpreter also runs foreign code. A file that cannot be read
// gives no evidence, and every content row only restricts. This is a
// boundary between cooperating programs of one account: an interpreter
// compiled to carry none of the table's markers is not caught.
func ClassifyProgram(program string, code Code) Code {
	return classifyAt(program, code, ClassifierRevision)
}

// ClassifierRevision is the revision of the rules ClassifyProgram applies.
// Revision 1 is the rule set every runtime applied before revisions were
// recorded; revision 2 adds the Python launcher (py, pyw) to the shared
// interpreters. A revision only adds reasons to run foreign code.
const ClassifierRevision = 2

// ForeignCodeSince is the earliest classifier revision whose rules mark
// program as running foreign code: the revision that introduced the oldest
// reason that marks it now, and 0 when the current rules find none. A
// program a revision's rules read as running none, and that ForeignCodeSince
// places after that revision, is marked only by reasons introduced later.
func ForeignCodeSince(program string, code Code) int {
	for at := 1; at <= ClassifierRevision; at++ {
		if classifyAt(program, code, at).RunsForeignCode {
			return at
		}
	}
	return 0
}

// classifyAt is ClassifyProgram under the rules of classifier revision at.
func classifyAt(program string, code Code, at int) Code {
	code.SharedInterpreter, code.RunsForeignCode, code.ForeignCode = false, false, ""
	shared, own := sharedInterpreter(program, code, at)
	switch {
	case shared:
		code.SharedInterpreter, code.RunsForeignCode, code.ForeignCode = true, true, ForeignCodeSharedInterpreter
	case own:
		code.RunsForeignCode, code.ForeignCode = true, ForeignCodeAppInterpreter
	default:
		if evidence := imageForeignCodeFile(program); evidence != "" {
			code.RunsForeignCode, code.ForeignCode = true, evidence
		}
	}
	return code
}

// SharedInterpreterProgram is ClassifyProgram's SharedInterpreter alone,
// without reading the program image's markers: a program on the reviewed
// list's first section, the interpreters (TD83). A shared command-line
// client is not one; ScriptHostProgram reads both sections.
func SharedInterpreterProgram(program string, code Code) bool {
	shared, _ := sharedInterpreter(program, code, ClassifierRevision)
	return shared
}

// ScriptHostProgram reports whether program is a script host (architect
// ruling 40 and its second addendum, 2026-11-24): a program on either
// section of the reviewed list, a shared interpreter (SharedInterpreterProgram)
// or a shared command-line client a script drives (curl, wget). program is
// a subject program, a path or an msix:<family>, and code is the evidence the
// caller holds about it, whose OriginalName counts only when Trusted. A
// client is named by its trusted signed OriginalName, its file name after its
// 8.3 alias is resolved, the program file's own verified signature, or, for a
// file without a trusted signature, its version resource (the image marker
// table), so a renamed copy is still one. A packaged program is a script host by
// its family (SharedInterpreterPackage) or by the trusted signed OriginalName
// of its image, so Python from the Microsoft Store, whose python.exe carries
// its signed name, is one whatever its family is called. A packaged image
// named as Bun itself is an application's own standalone image, as
// sharedInterpreter reads one, and stays its package's. This is the one
// script-host check: the gateway, rights' elevated exemption and asks'
// ScriptHostSubject read it.
func ScriptHostProgram(program string, code Code) bool {
	if SharedInterpreterProgram(program, code) {
		return true
	}
	if strings.HasPrefix(program, PackagedProgramPrefix) {
		return code.Trusted && scriptHostName(code.OriginalName) && !bunFileName(code.OriginalName)
	}
	if code.Trusted && sharedClientName(code.OriginalName) ||
		sharedClientFileName(program) || sharedClientFileName(longFileName(program)) {
		return true
	}
	names := programFileNames(program)
	return sharedClientName(names.signed) || sharedClientFileName(names.unsigned)
}

// sharedInterpreter reports whether program is a shared interpreter, and
// whether it is an application's own interpreter copy instead, under the
// rules of classifier revision at.
func sharedInterpreter(program string, code Code, at int) (shared, own bool) {
	if family, ok := strings.CutPrefix(program, PackagedProgramPrefix); ok {
		return SharedInterpreterPackage(family), false
	}
	named := code.Trusted && sharedInterpreterNameAt(code.OriginalName, at) ||
		sharedInterpreterFileNameAt(program, at) || sharedInterpreterFileNameAt(longFileName(program), at)
	if !named && !filepath.IsAbs(program) {
		return false, false
	}
	switch readVenvAt(program) {
	case venvHomeFile, venvUnverified:
		return true, false
	case venvOwnCopy:
		if named || sharedInterpreterFile(program, at) {
			return false, true
		}
		return false, false
	}
	if !named && !sharedInterpreterFile(program, at) {
		return false, false
	}
	// A Bun standalone executable keeps the runtime's version resource
	// (stock OpenCode 1.18.31 on Windows: OriginalFilename bun.exe,
	// FileDescription Bun) but is its application's own image; its markers
	// decide whether it runs foreign code. Only Bun's own name evidence
	// earns this: python.exe or node.exe carrying a graph stays shared.
	if bunNamed(program, code, named) && bunStandaloneFile(program) {
		return false, false
	}
	return true, false
}

// bunNamed reports whether the name evidence for program is Bun's own: the
// trusted OriginalName in code or in the program file's own signature is
// Bun's (bun.exe), or the program's file name, after its 8.3 alias is
// resolved, is bun. named is whether the file name or the trusted
// OriginalName in code named a shared interpreter. The version resource of a
// file without a trusted signature counts only when it is the only name
// evidence and names Bun alone: unsigned evidence never removes a restriction
// other evidence set.
func bunNamed(program string, code Code, named bool) bool {
	if code.Trusted && bunFileName(code.OriginalName) ||
		bunFileName(program) || bunFileName(longFileName(program)) {
		return true
	}
	names := programFileNames(program)
	return bunFileName(names.signed) || !named && bunFileName(names.unsigned)
}

// longFileName is program with its file name in long form, for the checks
// that read the file name alone: CanonicalProgramPath when the file name
// itself is shaped like a short (8.3) alias, and program as it is otherwise,
// whose file name a short folder leaves unchanged.
func longFileName(program string) string {
	if !HasShortNameComponent(program[strings.LastIndexAny(program, `/\`)+1:]) {
		return program
	}
	return CanonicalProgramPath(program)
}

// bunImages caches bunStandalone by file stamp.
var bunImages fileCache[bool]

// bunGraphRead is the one image read bunStandaloneFile makes; tests count it.
var bunGraphRead = bunStandalone

// bunStandaloneFile reports whether the program file carries a Bun
// standalone module graph, read once per file stamp. It reads the image's
// headers and its last bytes, never the whole file; a file that cannot be
// read carries none. The answer is remembered only when the file's stamp
// after the read is the stamp before it.
func bunStandaloneFile(program string) bool {
	if bun, ok := bunImages.lookup(program); ok {
		return bun
	}
	f, info, stamp, ok := openStamped(program)
	if !ok {
		return false
	}
	defer f.Close()
	if bun, ok := bunImages.get(stamp); ok {
		return bun
	}
	bun := bunGraphRead(f, info.Size())
	bunImages.keep(f, stamp, bun)
	return bun
}

// readVenvAt is readVenv's state for an absolute local path, and venvNone
// otherwise.
func readVenvAt(program string) venvState {
	if !filepath.IsAbs(program) || LocalPath(program) != nil {
		return venvNone
	}
	state, _ := readVenv(program)
	return state
}

// fileNames is the reviewed-list name a program file's own contents carry.
// signed is the trusted OriginalName of a file whose signature verifies, and
// unsigned the version-field name (versionFieldName) of a file whose
// signature does not; at most one is set.
type fileNames struct{ signed, unsigned string }

// signedInterpreters caches a program file's fileNames by file stamp. A file
// replaced or rewritten in place has another stamp and is verified again.
var signedInterpreters fileCache[fileNames]

// verifyProgramFile reads a program file's signature; tests replace it.
var verifyProgramFile = verifyOpenFile

// sharedInterpreterFile reports whether the contents of the file at program
// name a shared interpreter under the rules of classifier revision at: its trusted OriginalName, so a renamed signed
// copy is still caught, or, without a trusted signature, its version
// resource, so a renamed copy stripped of its signature is too.
func sharedInterpreterFile(program string, at int) bool {
	names := programFileNames(program)
	return sharedInterpreterNameAt(names.signed, at) || sharedInterpreterFileNameAt(names.unsigned, at)
}

// programFileNames reads the reviewed-list names the file at program carries
// (fileNames), once per file stamp. A missing file, a non-local path and a
// platform without file verification read as no evidence, and a failed read
// is not remembered. The file is held open and stamped before the
// verification and again after it; the names are remembered only when the
// two stamps are equal. The verification and the version resource read the
// held file itself. On Windows its final path is a native policy hint;
// signature and resource evidence are read from the handle and native trust
// state. The signature-specific opener permits rename and excludes writers.
func programFileNames(program string) fileNames {
	if names, ok := signedInterpreters.lookup(program); ok {
		return names
	}
	f, _, stamp, ok := openStampedWith(program, openHeldProgram)
	if !ok {
		return fileNames{}
	}
	defer f.Close()
	if names, ok := signedInterpreters.get(stamp); ok {
		return names
	}
	// A reading of the same file running now (the background scan starts
	// one) answers this one.
	reading, lead := fileNameReadings.join(stamp)
	if !lead {
		<-reading.done
		if reading.kept {
			return reading.names
		}
		names, _ := readFileNames(f, program, stamp)
		return names
	}
	defer fileNameReadings.end(stamp, reading)
	reading.names, reading.kept = readFileNames(f, program, stamp)
	return reading.names
}

// readFileNames reads the names f carries; kept is whether they were
// remembered for stamp.
func readFileNames(f *os.File, program, stamp string) (names fileNames, kept bool) {
	path, ok := heldFilePath(f, program)
	if !ok {
		return fileNames{}, false
	}
	code, _, err := verifyProgramFile(f, path, nil)
	if errors.Is(err, ErrUnimplemented) {
		// A platform that verifies no file reads no names; that holds for the stamp.
		return fileNames{}, signedInterpreters.keep(f, stamp, fileNames{})
	}
	if err != nil {
		return fileNames{}, false
	}
	switch {
	case code.Trusted && scriptHostName(code.OriginalName):
		names.signed = code.OriginalName
	case !code.Trusted:
		names.unsigned = versionFieldName(f)
	}
	return names, signedInterpreters.keep(f, stamp, names)
}

// fileNameReading is one reading of a file's names, by stamp, running now.
type fileNameReading struct {
	done  chan struct{}
	names fileNames
	kept  bool
}

// fileNameReadings are the readings of file names running now, by file
// stamp.
var fileNameReadings fileNameReadingTable

type fileNameReadingTable struct {
	sync.Mutex
	running map[string]*fileNameReading
}

// join answers the reading of stamp running now, or starts one: lead is
// true for the caller that reads and then ends it.
func (t *fileNameReadingTable) join(stamp string) (reading *fileNameReading, lead bool) {
	t.Lock()
	defer t.Unlock()
	if running, ok := t.running[stamp]; ok {
		return running, false
	}
	if t.running == nil {
		t.running = map[string]*fileNameReading{}
	}
	reading = &fileNameReading{done: make(chan struct{})}
	t.running[stamp] = reading
	return reading, true
}

// end ends the reading of stamp.
func (t *fileNameReadingTable) end(stamp string, reading *fileNameReading) {
	t.Lock()
	delete(t.running, stamp)
	t.Unlock()
	close(reading.done)
}

// PublisherPermitRefusal is the sentence a refused publisher permit, licence
// or answering grant shows for a program that runs foreign code (ID-I1,
// TD83): what the evidence is, and the developer's remedy. It is "" for a
// Code ClassifyProgram found no foreign code in.
func (c Code) PublisherPermitRefusal() string {
	if !c.RunsForeignCode {
		return ""
	}
	const lead = "Publisher permits do not apply: "
	switch {
	case c.ForeignCode == ForeignCodeElectronRunAsNode:
		return lead + "this Electron program can run as Node.js, so any script can act as it. The developer turns the RunAsNode fuse off."
	case c.ForeignCode == ForeignCodeBunBeBun:
		return lead + "this Bun program runs any script when " + string(bunBeBun) + " is set. The developer builds it without " + string(bunBeBun) + " support."
	case c.ForeignCode == ForeignCodeInterpreterImage:
		return lead + "this program contains a script interpreter's command line, so any script can run as it. The developer ships the application's own program without the interpreter's entry point."
	case c.ForeignCode == ForeignCodeAppInterpreter:
		return lead + "this program is an application's own interpreter and runs the scripts it is given. The developer builds and signs an application-named host program."
	case strings.HasPrefix(c.ForeignCode, ForeignCodeEntitlementPrefix):
		entitlement := strings.TrimPrefix(c.ForeignCode, ForeignCodeEntitlementPrefix)
		return lead + "this program's signature carries " + entitlement + ", so code from outside it can run as it. The developer signs it without that entitlement."
	}
	return lead + "this program is a shared interpreter and runs any script. The developer ships the application's own program."
}
