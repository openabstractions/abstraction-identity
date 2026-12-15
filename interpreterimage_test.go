package identity_test

import (
	"bytes"
	"debug/elf"
	"os"
	"path/filepath"
	"runtime"

	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/hostfixture"
)

// An unsigned, renamed copy of the machine's own Python is still an
// interpreter. On Windows the copy is python.exe with its Authenticode
// certificate table stripped, named tool.exe: its version resource's
// OriginalFilename makes it the shared interpreter, and without that resource
// its import of Py_Main still makes it run foreign code. On Linux and macOS
// python3 copied to tool exports or imports Py_BytesMain.
func TestAnUnsignedRenamedPythonIsStillAnInterpreter(t *testing.T) {
	python, ok := hostfixture.InstalledPython()
	if !ok {
		t.Skip("no Python interpreter runs here")
	}
	dir := t.TempDir()
	if runtime.GOOS == "darwin" {
		t.Skip("the hosted macOS Python launcher carries no interpreter marker; the Mach-O marker check below uses a synthetic image")
	}
	if runtime.GOOS != "windows" {
		tool := hostfixture.UnsignedCopy(t, python, dir, "tool", false)
		requireFacts(t, "python3 copied to tool", classify(tool, identity.Code{}), false, true, identity.ForeignCodeInterpreterImage)
		return
	}
	tool := hostfixture.UnsignedCopy(t, python, dir, "tool.exe", false)
	if code, proof, err := identity.VerifyFile(tool, nil); err != nil || code.Trusted || proof == identity.ProofBound {
		t.Fatalf("the stripped copy still verifies: %+v %v %v", code, proof, err)
	}
	requireFacts(t, "python.exe stripped and renamed tool.exe", classify(tool, identity.Code{}), true, true, identity.ForeignCodeSharedInterpreter)
	if !identity.SharedInterpreterProgram(tool, identity.Code{}) || !identity.ScriptHostProgram(tool, identity.Code{}) {
		t.Error("the script-host checks miss the stripped copy")
	}
	bare := hostfixture.UnsignedCopy(t, python, dir, "helper.exe", true)
	got := classify(bare, identity.Code{})
	requireFacts(t, "python.exe stripped of its signature and version resource", got, false, true, identity.ForeignCodeInterpreterImage)
	if r := got.PublisherPermitRefusal(); !strings.Contains(r, "script interpreter") {
		t.Errorf("the interpreter-image refusal names no evidence: %q", r)
	}
	// A signed image that carries the capability stays a host:
	// the Python runtime library, renamed, exports Py_Main.
	libraries, _ := filepath.Glob(filepath.Join(filepath.Dir(python), "python3[0-9]*.dll"))
	if len(libraries) == 0 {
		t.Fatalf("no Python runtime library beside %s", python)
	}
	data, err := os.ReadFile(libraries[0])
	if err != nil {
		t.Fatal(err)
	}
	library := writeFile(t, filepath.Join(dir, "runtime.exe"), string(data))
	requireFacts(t, "the renamed Python runtime library", classify(library, identity.Code{}), false, true, identity.ForeignCodeInterpreterImage)
}

// The image marker table's negative fixtures:
// OA's own image (this test executable, built from OA's packages, and its
// copy), an Electron program with RunAsNode off and an ordinary program read
// clean.
func TestTheImageMarkerTableLeavesOrdinaryImagesClean(t *testing.T) {
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	clean := map[string]string{
		"OA's own image":                self,
		"a copy of OA's own image":      hostfixture.Plain(t, dir, "openabstractions.exe"),
		"Electron with RunAsNode off":   hostfixture.Electron(t, dir, "Signal.exe", false),
		"an ordinary program, unsigned": hostfixture.UnsignedCopy(t, ordinaryProgram(t), dir, "ordinary.exe", false),
	}
	if runtime.GOOS == "windows" {
		clean["a signed ordinary program"] = ordinaryProgram(t)
	}
	for name, program := range clean {
		requireFacts(t, name, classify(program, identity.Code{}), false, false, "")
		if identity.ScriptHostProgram(program, identity.Code{}) {
			t.Errorf("%s reads as a script host", name)
		}
	}
}

// ordinaryProgram is a program image every machine of the platform carries
// that runs no foreign code: Windows' own signed Notepad, and ls elsewhere.
func ordinaryProgram(t *testing.T) string {
	t.Helper()
	path := "/bin/ls"
	if runtime.GOOS == "windows" {
		path = filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	}
	if _, err := os.Stat(path); err != nil {
		t.Skipf("no ordinary program here: %v", err)
	}
	return path
}

// The symbol rows read a Mach-O symbol table on every platform: a macOS
// python3 imports _Py_BytesMain from the Python framework, while an
// application that embeds Python imports its embedding calls and reads
// clean.
func TestTheSymbolRowsReadAMachOSymbolTable(t *testing.T) {
	dir := t.TempDir()
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := identity.ImageForeignCode(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, symbol := range []string{"Py_BytesMain", "Py_Main", "Py_RunMain", "perl_parse", "ruby_run_node"} {
		if got := read(hostfixture.MachOImporting(t, dir, symbol, "Py_Initialize", symbol)); got != identity.ForeignCodeInterpreterImage {
			t.Errorf("an image importing %s reads %q", symbol, got)
		}
	}
	if got := read(hostfixture.MachOImporting(t, dir, "embedder", "Py_Initialize", "PyRun_SimpleString", "Py_Finalize")); got != "" {
		t.Errorf("an application embedding Python reads %q", got)
	}
}

// The symbol rows read an ELF dynamic symbol table on every platform: a Linux
// python3 exports Py_BytesMain, while an application that embeds Python
// reads clean.
func TestTheSymbolRowsReadAnELFDynamicSymbolTable(t *testing.T) {
	dir := t.TempDir()
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if f, err := elf.NewFile(bytes.NewReader(data)); err != nil {
			t.Fatalf("the fixture is no ELF image: %v", err)
		} else if _, err := f.DynamicSymbols(); err != nil {
			t.Fatalf("the fixture has no dynamic symbols: %v", err)
		}
		got, err := identity.ImageForeignCode(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := read(hostfixture.ELFImporting(t, dir, "python3", "Py_Initialize", "Py_BytesMain")); got != identity.ForeignCodeInterpreterImage {
		t.Errorf("an image exporting Py_BytesMain reads %q", got)
	}
	if got := read(hostfixture.ELFImporting(t, dir, "embedder", "Py_Initialize", "PyRun_SimpleString")); got != "" {
		t.Errorf("an application embedding Python reads %q", got)
	}
}

// A compressed ELF string table is never inflated: a 256 MiB zlib bomb behind
// the dynamic symbol table's strings gives no evidence and the read allocates
// a small part of it.
func TestACompressedELFSymbolTableIsNotInflated(t *testing.T) {
	const inflated = 256 << 20
	path := hostfixture.ELFCompressedStrings(t, t.TempDir(), "bomb", inflated, "Py_BytesMain")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > inflated/64 {
		t.Fatalf("the fixture is %d bytes, no bomb", len(data))
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := identity.ImageForeignCode(bytes.NewReader(data), int64(len(data)))
	runtime.ReadMemStats(&after)
	if err != nil || got != "" {
		t.Fatalf("the compressed table reads %q %v", got, err)
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 32<<20 {
		t.Fatalf("reading the image allocated %d bytes", grown)
	}
}
