//go:build windows

package identity

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// The image marker table's InternalName row: a copy of Windows' cmd.exe whose
// OriginalFilename is rewritten off the reviewed list still names the Command
// Processor by its InternalName, cmd. The copy sits outside System32, where
// its catalog signature does not reach, so it reads unsigned and its version
// resource counts.
func TestTheInternalNameRowNamesARenamedCommandProcessor(t *testing.T) {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	data, err := os.ReadFile(system)
	if err != nil {
		t.Skipf("no cmd.exe: %v", err)
	}
	at := descriptionOffset(t, data, "Cmd.Exe")
	copy(data[at:], utf16le("Abc.Exe"))
	program := filepath.Join(t.TempDir(), "tool.exe")
	if err := os.WriteFile(program, data, 0o755); err != nil {
		t.Fatal(err)
	}
	version, err := readVersionResource(bytes.NewReader(data))
	if err != nil || version.originalName != "Abc.Exe" || !SharedInterpreterFileName(version.internalName) {
		t.Fatalf("the rewritten copy's resource reads %+v %v", version, err)
	}
	if name := versionFieldName(bytes.NewReader(data)); name != version.internalName {
		t.Fatalf("the version-field rows read %q, want the InternalName %q", name, version.internalName)
	}
	code := ClassifyProgram(program, Code{})
	if !code.SharedInterpreter || !code.RunsForeignCode || code.ForeignCode != ForeignCodeSharedInterpreter {
		t.Fatalf("a renamed Command Processor reads %+v", code)
	}
}

// Unsigned evidence never removes a restriction: an unsigned image whose
// version resource names bun.exe and which carries a Bun standalone module
// graph is its application's own Bun image only when the resource is its only
// name evidence. Named node.exe it stays the shared interpreter its file name
// makes it. The image is a copy of cmd.exe with OriginalFilename and
// InternalName rewritten to Bun's and a graph at the end of the file.
func TestAnUnsignedBunResourceDoesNotExcuseAnInterpreterName(t *testing.T) {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	data, err := os.ReadFile(system)
	if err != nil {
		t.Skipf("no cmd.exe: %v", err)
	}
	copy(data[descriptionOffset(t, data, "Cmd.Exe"):], utf16le("bun.exe"))
	version, err := readVersionResource(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if at := descriptionOffset(t, data, version.internalName); len(version.internalName) == 3 {
		copy(data[at:], utf16le("bun"))
	}
	if name := versionFieldName(bytes.NewReader(data)); !bunFileName(name) {
		t.Fatalf("the rewritten resource names %q, want Bun alone", name)
	}
	graph := append(bytes.Repeat([]byte{0x42}, 256), bunTrailer...)
	data = append(data, graph...)
	data = binary.LittleEndian.AppendUint64(data, uint64(len(data)))
	dir := t.TempDir()
	for _, c := range []struct {
		name   string
		shared bool
	}{{"node.exe", true}, {"opencode.exe", false}} {
		program := filepath.Join(dir, c.name)
		if err := os.WriteFile(program, data, 0o755); err != nil {
			t.Fatal(err)
		}
		if !bunStandaloneFile(program) {
			t.Fatalf("%s carries no Bun graph", c.name)
		}
		if code := ClassifyProgram(program, Code{}); code.SharedInterpreter != c.shared {
			t.Errorf("%s with an unsigned Bun resource and graph reads %+v, want SharedInterpreter %t", c.name, code, c.shared)
		}
	}
}
