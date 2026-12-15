package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// devCert is a self-signed certificate DER with the given extended key
// usage.
func devCert(t *testing.T, usage []x509.ExtKeyUsage) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Fixture (OpenAbstractions development)"},
		NotBefore:    time.Now().Add(-certificateMargin),
		NotAfter:     time.Now().Add(certificateMargin),
		ExtKeyUsage:  usage,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// An entry round-trips through its file form, and each malformed entry is
// refused.
func TestDevTrustEntryParses(t *testing.T) {
	key := DevKey{Platform: "windows", PublicKey: devCert(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}),
		Publisher: "openabstractions-release", Created: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC), CreatedBy: "S-1-5-21-1"}
	name, raw, err := EncodeDevTrustEntry(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeDevTrustEntry(name, raw)
	if err != nil || got.KeyID+".json" != name || got.Publisher != key.Publisher || !got.Created.Equal(key.Created) {
		t.Fatalf("%+v %v", got, err)
	}
	for platform, ok := range map[string]bool{"darwin": true, "linux": true, "plan9": false} {
		other := strings.Replace(string(raw), `"platform": "windows"`, `"platform": "`+platform+`"`, 1)
		if _, err := DecodeDevTrustEntry(name, []byte(other)); (err == nil) != ok {
			t.Fatalf("entry made on %s: %v", platform, err)
		}
	}
	if _, err := DecodeDevTrustEntry(strings.Repeat("0", 64)+".json", raw); err == nil {
		t.Fatal("an entry under another key's name was read")
	}
	extra := strings.Replace(string(raw), `"format": 1,`, `"format": 1, "extra": true,`, 1)
	if _, err := DecodeDevTrustEntry(name, []byte(extra)); err == nil {
		t.Fatal("an entry with an unknown field was read")
	}
	for _, publisher := range []string{"", "-lead", "trail-", "a/b", strings.Repeat("a", 129)} {
		bad := strings.Replace(string(raw), `"openabstractions-release"`, `"`+publisher+`"`, 1)
		if _, err := DecodeDevTrustEntry(name, []byte(bad)); err == nil {
			t.Fatalf("publisher %q was read", publisher)
		}
	}
	if _, _, err := EncodeDevTrustEntry(DevKey{Platform: "windows", PublicKey: devCert(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}), Publisher: "fixture", Created: key.Created}); err == nil {
		t.Fatal("a certificate without code-signing usage was accepted")
	}
	if _, _, err := EncodeDevTrustEntry(DevKey{Platform: "windows", PublicKey: key.PublicKey, Publisher: "authenticode-dn-sha256:" + strings.Repeat("ab", 32), Created: key.Created}); err != nil {
		t.Fatal("a catalogue signer value was refused:", err)
	}
}

// A list folder this account can write counts as empty, with an error the
// caller logs once.
func TestDevTrustListInAUserFolderIsIgnored(t *testing.T) {
	folder := t.TempDir()
	name, raw, err := EncodeDevTrustEntry(DevKey{Platform: "windows", PublicKey: devCert(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}),
		Publisher: "fixture", Created: time.Now().UTC().Round(0).Truncate(entryPrecision)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, name), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	keys, err := ReadDevTrust(folder)
	if err == nil || len(keys) != 0 {
		t.Fatalf("a user-writable list was read: %d keys, error %v", len(keys), err)
	}
	if keys, err := ReadDevTrust(filepath.Join(folder, "missing")); err != nil || len(keys) != 0 {
		t.Fatalf("a missing list: %d keys, error %v", len(keys), err)
	}
}

// certificateMargin is how far a test certificate's validity reaches either
// side of now; it is a validity period and limits no wait.
const certificateMargin = 60 * time.Minute

// entryPrecision is the precision of an entry's created time.
const entryPrecision = 1000 * time.Millisecond
