package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// The asking side and the saving side give one program one address: a
// running process's facts (FactsOfPeer) and the held file's facts
// (FactsOfHeldFile) name the same subject for every kind of program.
func TestOneAddressForProcessAndFile(t *testing.T) {
	root := subjectProgramDir(t)
	const codexFull = "OpenAI.Codex_26.1218.14179.0_x64__2p2nqsd0c76g0"
	const looseFull = "Loose.App_1.0.0.0_x64__2p2nqsd0c76g0"
	const devFull = "Dev.App_1.0.0.0_x64__2p2nqsd0c76g0"
	folders := map[string]string{
		codexFull: filepath.Join(root, "WindowsApps", codexFull),
		looseFull: filepath.Join(root, "Loose", looseFull),
		devFull:   filepath.Join(root, "WindowsApps", devFull),
	}
	saved, savedRooted, savedSigned := packageInstallPath, packageRooted, packageSigned
	t.Cleanup(func() { packageInstallPath, packageRooted, packageSigned = saved, savedRooted, savedSigned })
	packageInstallPath = func(full string) (string, error) {
		if folder, ok := folders[full]; ok {
			return folder, nil
		}
		return "", os.ErrNotExist
	}
	packageRooted = func(folder string) (bool, error) {
		return SamePathName(filepath.Dir(folder), filepath.Join(root, "WindowsApps")), nil
	}
	packageSigned = func(full string) (bool, error) { return full != devFull, nil }

	file := func(parts ...string) string {
		path := filepath.Join(parts...)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("MZ fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	signed := func(product, original string) Code {
		return Code{Trusted: true, Organization: "Maker Inc", CommonName: "Maker Inc", Country: "US", Product: product, OriginalName: original}
	}
	codex := file(folders[codexFull], "app", "resources", "codex.exe")
	claude := file(folders[codexFull], "app", "claude.exe")
	runner := file(folders[codexFull], "app", "python.exe")
	loose := file(folders[looseFull], "app.exe")
	dev := file(folders[devFull], "app.exe")
	outside := file(root, "Programs", "tool.exe")
	copyOfCodex := file(root, "Copies", codexFull, "app", "resources", "codex.exe")
	// An Electron image in the package with RunAsNode on runs foreign code.
	electron := file(folders[codexFull], "app", "helper.exe")
	if err := os.WriteFile(electron, append(append([]byte("MZ fixture "), electronSentinel...), 1, 1, '1'), 0o600); err != nil {
		t.Fatal(err)
	}
	// A package folder Windows gives no answer for: its facts cannot be read.
	unread := file(root, "WindowsApps", "Unread.App_1.0.0.0_x64__2p2nqsd0c76g0", "app.exe")

	cases := []struct {
		name    string
		path    string
		pkg     string
		code    Code
		catalog bool
		want    string
	}{
		{"package program without a product, carrying its package", codex, codexFull, signed("", ""), false, "msix:OpenAI.Codex_2p2nqsd0c76g0"},
		{"package program without a product, started without its package", codex, "", signed("", ""), false, "msix:OpenAI.Codex_2p2nqsd0c76g0"},
		{"package program stating a product", claude, codexFull, signed("Claude", "claude.exe"), false, ""},
		{"packaged runner", runner, codexFull, Code{}, false, runner},
		{"package from a loose folder", loose, "", Code{}, false, loose},
		{"Developer-signed package", dev, "", Code{}, false, dev},
		{"signed with a product outside a package", outside, "", signed("Tool", "tool.exe"), false, ""},
		{"signed without a product outside a package", outside, "", signed("", ""), false, outside},
		{"unsigned", outside, "", Code{}, false, outside},
		{"a renamed copy of the signed Python launcher", outside, "", signed("Python", "py.exe"), false, outside},
		{"catalog-signed", outside, "", signed("Tool", "tool.exe"), true, outside},
		{"a folder named like a package outside the package root", copyOfCodex, "", Code{}, false, copyOfCodex},
		{"an Electron image with RunAsNode in the package", electron, codexFull, signed("", ""), false, electron},
		{"a package whose facts cannot be read", unread, "", signed("", ""), false, unread},
	}
	for _, c := range cases {
		code := c.code
		code.Catalog = c.catalog
		want := c.want
		if want == "" {
			subject, ok := PublisherSubject(c.path, code, ProofBound)
			if !ok {
				t.Fatalf("%s: the fixture states no publisher", c.name)
			}
			want = subject
		}
		peer := &Peer{
			Path: attr("path", c.path, ProofBound, "fixture"),
			Code: attr("code", code, ProofBound, "fixture"),
		}
		if c.pkg != "" {
			peer.Package = attr("package", c.pkg, ProofSigned, "fixture")
		}
		facts, err := FactsOfPeer(peer, ProofBound)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		asking, ok := ProgramAddress(facts)
		if !ok {
			t.Fatalf("%s: the process has no address", c.name)
		}
		f, err := os.Open(c.path)
		if err != nil {
			t.Fatal(err)
		}
		saving, ok := ProgramAddress(FactsOfHeldFile(f, c.path, code, ProofBound))
		f.Close()
		if !ok || asking != saving || asking != CanonicalProgramPath(want) && asking != want {
			t.Fatalf("%s: process %q, held file %q, want %q", c.name, asking, saving, want)
		}
	}

	boxed := &Peer{
		Path: attr("path", outside, ProofBound, "fixture"),
		User: attr("user", User{Container: Container{Kind: "appcontainer", Box: "opencode/0123456789abcdef"}}, ProofKernel, "fixture"),
	}
	if got, err := SubjectProgram(boxed, ProofBound); err != nil || got != "box:opencode/0123456789abcdef" {
		t.Fatalf("boxed process named %q %v", got, err)
	}
	if system := os.Getenv("SystemRoot"); system != "" {
		program := filepath.Join(system, "System32", "notepad.exe")
		got, ok := ProgramAddress(ProgramFacts{Path: program, Code: signed("Windows", "notepad.exe"), Proof: ProofBound})
		if !ok || got != CanonicalProgramPath(program) {
			t.Fatalf("an operating-system program named %q", got)
		}
	}
}
