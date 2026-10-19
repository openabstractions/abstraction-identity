package identity

import "testing"

func TestProgramFileTitle(t *testing.T) {
	tests := []struct{ path, want string }{
		{`C:\Programs\Ollama\ollama.exe`, "Ollama"},
		{`C:\Programs\LM Studio\LM Studio.ExE`, "LM Studio"},
		{`C:\Programs/render_worker.EXE`, "Render_worker"},
		{"/usr/local/bin/ollama", "Ollama"},
		{"/opt/oa/worker.bin", "Worker.bin"},
		{"render_worker_8wekyb3d8bbwe", "Render_worker_8wekyb3d8bbwe"},
		{"msix:Microsoft.WindowsTerminal_8wekyb3d8bbwe", "Microsoft.WindowsTerminal"},
		{"msix:Example.App.exe_8wekyb3d8bbwe", "Example.App.exe"},
		{"msix:Microsoft.WindowsTerminal_short", ""},
		{"msix:", ""},
		{`C:\Programs\`, ""},
		{"name\x00.exe", ""},
		{"name\n.exe", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := ProgramFileTitle(tt.path); got != tt.want {
			t.Errorf("ProgramFileTitle(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}
