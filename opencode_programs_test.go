package identity

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// OpenCode's shipped programs are their own applications, never script
// hosts, so their chats may use stored chat text. Each row carries the
// properties read from the real file: OpenCode CLI 2.5.1 is a Bun standalone
// signed with Bun's own version resource (OriginalFilename bun.exe); OpenCode
// Desktop 1.18.34 is an Electron program whose signed OriginalFilename is
// empty; a packaged JavaScript app built as a Node single executable carries
// its own version resource. Plain Node stays a script host.
func TestOpenCodeProgramsAreNoScriptHosts(t *testing.T) {
	graph := append(bytes.Repeat([]byte{0x42}, 256), bunTrailer...)
	bun := binary.LittleEndian.AppendUint64(append([]byte("MZ"), graph...), uint64(len(graph)+2))
	dir := t.TempDir()
	for _, c := range []struct {
		name, file string
		image      []byte
		code       Code
		scriptHost bool
	}{
		{"OpenCode CLI 2.5.1", "opencode.exe", bun, Code{Trusted: true, OriginalName: "bun.exe"}, false},
		{"OpenCode Desktop 1.18.34", "OpenCode.exe", []byte("MZ electron"), Code{Trusted: true, OriginalName: ""}, false},
		{"Node single executable with its own resource", "opencode-long-chat.exe", []byte("MZ sea"), Code{Trusted: true, OriginalName: "opencode-long-chat.exe"}, false},
		{"Node", "node.exe", []byte("MZ node"), Code{Trusted: true, OriginalName: "node.exe"}, true},
	} {
		program := filepath.Join(dir, c.file)
		if err := os.WriteFile(program, c.image, 0o755); err != nil {
			t.Fatal(err)
		}
		if got := ScriptHostProgram(program, c.code); got != c.scriptHost {
			t.Errorf("%s: script host %v, want %v", c.name, got, c.scriptHost)
		}
	}
}
