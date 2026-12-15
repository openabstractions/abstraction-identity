//go:build darwin && cgo

package identity

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func verifyHeldPath(t *testing.T, path string) (Code, Proof) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	code, proof, err := VerifyHeldFile(f, nil)
	if err != nil {
		t.Fatalf("VerifyHeldFile(%s): %v", path, err)
	}
	return code, proof
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDarwinVerifyHeldFileNamesAnAppleAnchoredTeam(t *testing.T) {
	// A platform binary is valid and names no team.
	code, proof := verifyHeldPath(t, "/bin/ls")
	if proof != ProofBound || !code.Trusted || code.TeamAnchored || code.TeamID != "" {
		t.Fatalf("/bin/ls: %v %+v", proof, code)
	}

	dir := t.TempDir()
	unsigned := filepath.Join(dir, "unsigned")
	copyFile(t, "/bin/ls", unsigned)
	if out, err := exec.Command("codesign", "--remove-signature", unsigned).CombinedOutput(); err != nil {
		t.Fatalf("codesign --remove-signature: %v %s", err, out)
	}
	if code, proof := verifyHeldPath(t, unsigned); proof != ProofUnsigned || code.Trusted {
		t.Fatalf("unsigned: %v %+v", proof, code)
	}

	adhoc := filepath.Join(dir, "adhoc")
	copyFile(t, unsigned, adhoc)
	if out, err := exec.Command("codesign", "-s", "-", "-f", adhoc).CombinedOutput(); err != nil {
		t.Fatalf("codesign -s -: %v %s", err, out)
	}
	code, proof = verifyHeldPath(t, adhoc)
	if proof != ProofBound || code.TeamAnchored || code.TeamID != "" {
		t.Fatalf("ad hoc: %v %+v", proof, code)
	}
	if s, ok := PublisherSubject(adhoc, code, proof); ok {
		t.Fatalf("ad hoc names a publisher %q", s)
	}

	// A held file whose bytes change after signing is refused.
	tampered := filepath.Join(dir, "tampered")
	copyFile(t, adhoc, tampered)
	f, err := os.OpenFile(tampered, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xff, 0xff, 0xff, 0xff}, 0x2000); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if code, proof := verifyHeldPath(t, tampered); proof != ProofInvalid || code.Trusted {
		t.Fatalf("tampered: %v %+v", proof, code)
	}

	// A Developer ID program on this Mac names its team and identifier,
	// and its publisher subject is publisher:<team>/<identifier>.
	apps, _ := filepath.Glob("/Applications/*.app/Contents/MacOS/*")
	for _, program := range apps {
		f, err := os.Open(program)
		if err != nil {
			continue
		}
		team, identifier, err := HeldFileSigner(f)
		f.Close()
		if err != nil || team == "" {
			continue
		}
		code, proof := verifyHeldPath(t, program)
		if proof != ProofBound || !code.TeamAnchored || code.TeamID != team || code.Product != identifier {
			t.Fatalf("%s: %v %+v, want team %s identifier %s", program, proof, code, team, identifier)
		}
		subject, ok := PublisherSubject(program, code, proof)
		t.Logf("%s: %s %v", program, subject, ok)
		return
	}
	t.Log("no Developer ID program under /Applications")
}
