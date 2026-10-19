package identity

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestBoxNames pins the box grammar ID-O1 states: the profile name, the box
// it names and the subject programs rights stores.
func TestBoxNames(t *testing.T) {
	profile, ok := BoxProfile("opencode", "0123456789abcdef")
	if !ok || profile != "oa.app.opencode.0123456789abcdef" {
		t.Fatalf("BoxProfile = %q %v", profile, ok)
	}
	if box, ok := BoxOfProfile(profile); !ok || box != "opencode/0123456789abcdef" {
		t.Fatalf("BoxOfProfile = %q %v", box, ok)
	}
	long := strings.Repeat("a", 40)
	if p, ok := BoxProfile(long, "0123456789abcdef"); !ok || len(p) != 64 {
		t.Fatalf("a 40-character app must fit 64 characters: %q %v", p, ok)
	}
	for _, name := range []string{
		"oa.app.opencode",                    // the fixed application profile
		"oa.app.opencode.copy-1",             // a second installation's label
		"oa.app.leftover-test.12345",         // a test profile
		"oa.app.opencode.0123456789ABCDEF",   // upper-case digits
		"oa.app.opencode.0123456789abcde",    // 15 digits
		"oa.engine.pytorch.0123456789abcdef", // an engine
		"oa.app.Open.0123456789abcdef",       // upper-case app
		"oa.app.-x.0123456789abcdef",         // leading hyphen
		"oa.app." + strings.Repeat("a", 41) + ".0123456789abcdef",
	} {
		if box, ok := BoxOfProfile(name); ok {
			t.Errorf("%q names box %q", name, box)
		}
	}
	for program, want := range map[string]string{
		"box:opencode/0123456789abcdef": "box:opencode",
		"box:opencode":                  "",
		"box:opencode/0123":             "",
		"box:Open/0123456789abcdef":     "",
		"box:":                          "",
		`C:\opencode.exe`:               "",
	} {
		app, ok := BoxAppSubject(program)
		if app != want || ok != (want != "") {
			t.Errorf("BoxAppSubject(%q) = %q %v, want %q", program, app, ok, want)
		}
	}
	for program, valid := range map[string]bool{
		"box:opencode/0123456789abcdef": true, "box:opencode": true, "box:opencode/": false,
		"box:opencode/0123456789abcdef/x": false, "box:/0123456789abcdef": false, "msix:a_b": false,
	} {
		if ValidBoxSubject(program) != valid {
			t.Errorf("ValidBoxSubject(%q) != %v", program, valid)
		}
	}
	// A box subject is no path program: path comparisons never match it.
	if ValidSubjectProgram("box:opencode/0123456789abcdef") || SameSubjectProgram("box:opencode", "box:opencode") {
		t.Fatal("a box subject reads as a path program")
	}
}

// TestSubjectProgramOfBox: a peer whose kernel-proven user runs in an OA box
// is the box, whatever its image; one in any other container is its image.
func TestSubjectProgramOfBox(t *testing.T) {
	image := filepath.Join(t.TempDir(), "python.exe")
	if !filepath.IsAbs(image) {
		t.Skip("no absolute temporary folder")
	}
	peer := func(c Container, proof Proof) *Peer {
		return &Peer{
			User: attr("user", User{Kind: "windows", SID: "S-1-5-21-1-2-3-1001", Container: c}, proof, ""),
			Path: attr("path", image, ProofBound, ""),
		}
	}
	box := Container{Kind: "appcontainer", ID: "S-1-15-2-1-2-3-4-5-6-7", Box: "opencode/0123456789abcdef"}
	if got, err := SubjectProgram(peer(box, ProofKernel), ProofBound); err != nil || got != "box:opencode/0123456789abcdef" {
		t.Fatalf("boxed peer = %q %v", got, err)
	}
	other := box
	other.Box = ""
	if got, err := SubjectProgram(peer(other, ProofKernel), ProofBound); err != nil || got != CanonicalProgramPath(image) {
		t.Fatalf("unnamed container = %q %v", got, err)
	}
	// A user known below the kernel's proof names no box.
	if got, err := SubjectProgram(peer(box, ProofBound), ProofBound); err != nil || got != CanonicalProgramPath(image) {
		t.Fatalf("weak user = %q %v", got, err)
	}
}
