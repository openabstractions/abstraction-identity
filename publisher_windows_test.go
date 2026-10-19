//go:build windows

package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// embeddedSignedWindowsProgram is a program Windows ships with an embedded
// Authenticode signature chaining to a root the machine trusts, and a
// version resource naming its product. The positive OS path uses one: no
// test certificate is added to the machine's trusted roots.
func embeddedSignedWindowsProgram(t *testing.T) (string, Code) {
	t.Helper()
	root := os.Getenv("SystemRoot")
	for _, candidate := range []string{
		filepath.Join(root, "System32", "ntoskrnl.exe"),
		filepath.Join(root, "explorer.exe"),
		filepath.Join(root, "System32", "smss.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe"),
	} {
		code, proof, err := VerifyFile(candidate, nil)
		if err == nil && proof == ProofBound && code.Trusted && !code.Catalog && code.Product != "" && code.OriginalName != "" {
			return candidate, code
		}
	}
	t.Skip("no embedded-signed Windows program with a product name on this machine")
	return "", Code{}
}

// signedCopy copies an embedded-signed Windows program out of the Windows
// directory; its signature travels with its bytes.
func signedCopy(t *testing.T) (string, Code) {
	t.Helper()
	source, _ := embeddedSignedWindowsProgram(t)
	data, err := os.ReadFile(source)
	if err != nil {
		t.Skipf("cannot read %s: %v", source, err)
	}
	program := filepath.Join(t.TempDir(), "SignedApp.exe")
	if err := os.WriteFile(program, data, 0o644); err != nil {
		t.Fatal(err)
	}
	code, proof, err := VerifyFile(program, nil)
	if err != nil || proof != ProofBound || !code.Trusted || code.Catalog {
		t.Fatalf("copy of %s: %+v %v %v", source, code, proof, err)
	}
	return program, code
}

func TestWindowsProgramUnderTheWindowsDirectoryKeepsItsPath(t *testing.T) {
	program, code := embeddedSignedWindowsProgram(t)
	if _, ok := PublisherSubject(program, code, ProofBound); ok {
		t.Fatalf("%s named a publisher", program)
	}
}

func TestWindowsSignedProgramNamesItsPublisherAndProduct(t *testing.T) {
	program, code := signedCopy(t)
	if code.CommonName == "" || code.Organization == "" {
		t.Fatalf("%s: signer O %q CN %q", program, code.Organization, code.CommonName)
	}
	subject, ok := PublisherSubject(program, code, ProofBound)
	if !ok {
		t.Fatalf("%s: no publisher subject for %+v", program, code)
	}
	p, ok := ParsePublisherSubject(subject)
	if !ok || p.Organization != code.Organization || p.CommonName != code.CommonName || p.Product != code.Product || p.OriginalName != code.OriginalName {
		t.Fatalf("%s: %q parsed as %+v", program, subject, p)
	}
	t.Logf("%s -> %s", program, subject)
}

func TestWindowsCatalogSignedProgramNamesNoPublisher(t *testing.T) {
	notepad := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	code, proof, err := VerifyFile(notepad, nil)
	if err != nil || !code.Trusted {
		t.Skipf("notepad.exe not verifiable here: %v %+v", err, code)
	}
	if !code.Catalog {
		t.Skip("notepad.exe carries an embedded signature on this build")
	}
	if _, ok := PublisherSubject(notepad, code, proof); ok {
		t.Fatal("a catalog-signed program named a publisher")
	}
}

func TestWindowsSharedInterpreterNamesNoPublisher(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	code, proof, err := VerifyFile(ps, nil)
	if err != nil || !code.Trusted {
		t.Skipf("powershell.exe not verifiable here: %v", err)
	}
	// Whatever its signature, a shared interpreter runs any script.
	code.Catalog, code.CommonName, code.Organization, code.Product = false, "Microsoft Windows", "Microsoft Corporation", "Microsoft® Windows® Operating System"
	if _, ok := PublisherSubject(ps, code, proof); ok {
		t.Fatal("a shared interpreter named a publisher")
	}
}
