//go:build oa_identitytest && windows

package identity

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// devSignedCopy signs a copy of a system program with a new self-signed
// code-signing key in this account's certificate store, as dev trust makes
// one, and returns the copy and the certificate DER. The key leaves the
// store at cleanup.
func devSignedCopy(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	program := filepath.Join(dir, "probe.exe")
	data, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, data, 0o700); err != nil {
		t.Fatal(err)
	}
	script := `$ErrorActionPreference = 'Stop'
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject ('CN=' + $env:OA_TEST_SUBJECT) -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(1)
try {
  $r = Set-AuthenticodeSignature -FilePath $env:OA_PROBE -Certificate $c -HashAlgorithm SHA256
  if ($r.SignerCertificate -eq $null) { throw 'not signed' }
  [Convert]::ToBase64String($c.RawData)
} finally {
  Remove-Item ('Cert:\CurrentUser\My\' + $c.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue
  Remove-Item ('Cert:\CurrentUser\CA\' + $c.Thumbprint) -ErrorAction SilentlyContinue
}`
	cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	var tag [6]byte
	if _, err := rand.Read(tag[:]); err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(os.Environ(), "OA_PROBE="+program, "OA_TEST_SUBJECT=oa-test-"+hex.EncodeToString(tag[:]))
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("no Authenticode signing here: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	return program, der
}

// A build signed with a listed development key stands for its
// dev-publisher subject; while the key is not listed, or after the image is
// changed, it is invalid; removing the entry ends its standing at the next
// decision.
func TestListedDevKeySignsADevPublisher(t *testing.T) {
	program, der := devSignedCopy(t)
	key := DevKey{Platform: "windows", PublicKey: der, Publisher: "openabstractions-release", Created: time.Now().UTC()}
	name, _, err := EncodeDevTrustEntry(key)
	if err != nil {
		t.Fatal(err)
	}
	key.KeyID = strings.TrimSuffix(name, ".json")
	set := IdentityTestDevTrust(t, nil)

	if code, proof, _ := VerifyFile(program, nil); code.Trusted || proof != ProofInvalid {
		t.Fatalf("an unlisted key: %+v %v", code, proof)
	}
	set([]DevKey{key})
	code, proof, err := VerifyFile(program, nil)
	if err != nil || !code.Trusted || proof != ProofBound || code.DevKeyID != key.KeyID || code.DevPublisher != key.Publisher {
		t.Fatalf("a listed key: %+v %v %v", code, proof, err)
	}
	subject, ok := PublisherSubject(program, code, proof)
	if !ok || !strings.HasPrefix(subject, DevPublisherSubjectPrefix+"openabstractions-release/") || !ValidPublisherSubject(subject) {
		t.Fatalf("subject %q %v", subject, ok)
	}
	set(nil)
	if _, ok := PublisherSubject(program, code, proof); ok {
		t.Fatal("a removed key still names a publisher")
	}
	set([]DevKey{key})
	data, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/3] ^= 0xff
	tampered := filepath.Join(filepath.Dir(program), "tampered.exe")
	if err := os.WriteFile(tampered, data, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, proof, _ := VerifyFile(tampered, nil); code.Trusted || proof != ProofInvalid {
		t.Fatalf("a tampered image: %+v %v", code, proof)
	}
}
