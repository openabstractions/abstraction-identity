//go:build windows

package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// testRoot is a self-signed root certificate made in memory.
func testRoot(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root (OA test)"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// holding injects a machine root lookup that holds exactly roots.
func holding(t *testing.T, roots ...[]byte) {
	t.Helper()
	saved := machineRootHolds
	t.Cleanup(func() { machineRootHolds = saved })
	machineRootHolds = func(digest [sha256.Size]byte) bool {
		for _, root := range roots {
			if sha256.Sum256(root) == digest {
				return true
			}
		}
		return false
	}
}

var namedSigner = trustSigner{subject: "Anthropic, PBC", issuer: "Code Signing CA (OA test)", publisherKey: "authenticode-dn-sha256:00",
	name: leafSubject{organization: "Anthropic, PBC", commonName: "Anthropic, PBC", country: "US"}}

// A signer whose chain WinVerifyTrust built ends in a root of the machine's
// stores keeps its names.
func TestMachineRootNamesMaker(t *testing.T) {
	root := testRoot(t)
	holding(t, root)
	if got := namesUnderMachineRoot(namedSigner, root); got != namedSigner {
		t.Fatalf("names dropped under a machine root: %+v", got)
	}
}

// A root found only in the account's stores names nobody: the code keeps no
// subject, issuer, publisher, maker or P-06 key. So does a chain whose root
// could not be read. The machine's real stores do not hold a root made in
// memory; the test changes no store.
func TestAccountRootNamesNoMaker(t *testing.T) {
	root, other := testRoot(t), testRoot(t)
	if machineRootHolds(sha256.Sum256(root)) {
		t.Fatal("a machine store holds a root made in memory")
	}
	holding(t, other)
	if got := namesUnderMachineRoot(namedSigner, root); got != (trustSigner{}) {
		t.Fatalf("names kept under an account root: %+v", got)
	}
	if got := namesUnderMachineRoot(namedSigner, nil); got != (trustSigner{}) {
		t.Fatalf("names kept with no root read: %+v", got)
	}
	// The lookup compares whole certificates by SHA-256.
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertCloseStore(store, 0)
	cert, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &root[0], uint32(len(root)))
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CertAddCertificateContextToStore(store, cert, windows.CERT_STORE_ADD_ALWAYS, nil); err != nil {
		t.Fatal(err)
	}
	windows.CertFreeCertificateContext(cert)
	if found, read := storeHolds(store, sha256.Sum256(root)); !found || !read {
		t.Fatal("storeHolds does not find the root by the whole certificate's SHA-256")
	}
	if found, read := storeHolds(store, sha256.Sum256(other)); found || !read {
		t.Fatal("storeHolds does not match by the whole certificate's SHA-256")
	}
}
