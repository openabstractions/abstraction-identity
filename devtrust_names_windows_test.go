//go:build oa_identitytest && windows

package identity

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A listed development key whose certificate copies a release signer's
// names verifies with signer names from its list entry, and none of the
// certificate's names reach the Code.
func TestListedDevKeyCarriesNoCertificateNames(t *testing.T) {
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
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Example Vendor, O=Example Vendor, C=US' -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(1)
try {
  $r = Set-AuthenticodeSignature -FilePath $env:OA_PROBE -Certificate $c -HashAlgorithm SHA256
  if ($r.SignerCertificate -eq $null) { throw 'not signed' }
  [Convert]::ToBase64String($c.RawData)
} finally {
  Remove-Item ('Cert:\CurrentUser\My\' + $c.Thumbprint) -ErrorAction SilentlyContinue
  Remove-Item ('Cert:\CurrentUser\CA\' + $c.Thumbprint) -ErrorAction SilentlyContinue
}`
	cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "OA_PROBE="+program)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("no Authenticode signing here: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	key := DevKey{Platform: "windows", PublicKey: der, Publisher: "acme", Created: time.Now().UTC()}
	name, _, err := EncodeDevTrustEntry(key)
	if err != nil {
		t.Fatal(err)
	}
	key.KeyID = strings.TrimSuffix(name, ".json")
	IdentityTestDevTrust(t, []DevKey{key})

	code, proof, err := VerifyFile(program, nil)
	if err != nil || !code.Trusted || proof != ProofBound || code.DevPublisher != "acme" {
		t.Fatalf("a listed key: %+v %v %v", code, proof, err)
	}
	want := DevPublisherSubjectPrefix + "acme"
	if code.Subject != want || code.Issuer != want || code.CommonName != want || code.Organization != "" || code.Country != "" {
		t.Fatalf("signer names %q %q %q %q %q, want %q", code.Subject, code.Issuer, code.CommonName, code.Organization, code.Country, want)
	}
}
