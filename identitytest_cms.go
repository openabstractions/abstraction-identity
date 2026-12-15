//go:build oa_identitytest

package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

// IdentityTestSigner exists only with oa_identitytest. It is a throw-away
// code-signing certificate and its key, made in memory for a test.
type IdentityTestSigner struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// IdentityTestNewSigner makes a code-signing certificate for subject, issued
// by issuer, or self-signed when issuer is nil. With ca set the certificate
// is a certificate authority instead.
func IdentityTestNewSigner(t testing.TB, subject pkix.Name, issuer *IdentityTestSigner, ca bool) IdentityTestSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: subject, NotBefore: time.Now().AddDate(0, 0, -1), NotAfter: time.Now().AddDate(0, 0, 1),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	if ca {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	}
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.Cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return IdentityTestSigner{cert, key}
}

func newTestSigner(t testing.TB, cn string) IdentityTestSigner {
	return IdentityTestNewSigner(t, pkix.Name{CommonName: cn}, nil, false)
}

// Sign is content's detached signature in signtool's form: no signed
// attributes, an ECDSA signature over the content's SHA-256.
func (s IdentityTestSigner) Sign(t testing.TB, content []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(content)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sha := pkix.AlgorithmIdentifier{Algorithm: oidSHA256}
	type signerInfo struct {
		Version         int
		SID             cmsIssuerAndSerial
		DigestAlgorithm pkix.AlgorithmIdentifier
		SignatureAlgo   pkix.AlgorithmIdentifier
		Signature       []byte
	}
	type signedData struct {
		Version          int
		DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
		EncapContentInfo struct{ EContentType asn1.ObjectIdentifier }
		Certificates     asn1.RawValue `asn1:"tag:0"`
		SignerInfos      []signerInfo  `asn1:"set"`
	}
	sd := signedData{Version: 1, DigestAlgorithms: []pkix.AlgorithmIdentifier{sha}}
	sd.EncapContentInfo.EContentType = oidData
	sd.Certificates = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: s.Cert.Raw}
	sd.SignerInfos = []signerInfo{{Version: 1, SID: cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: s.Cert.RawIssuer}, Serial: s.Cert.SerialNumber},
		DigestAlgorithm: sha, SignatureAlgo: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256}, Signature: sig}}
	inner, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(cmsContentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// DevKey is s's certificate as a trust list entry for publisher.
func (s IdentityTestSigner) DevKey(publisher string) DevKey {
	sum := sha256.Sum256(s.Cert.Raw)
	return DevKey{KeyID: hex.EncodeToString(sum[:]), Platform: "linux", PublicKey: s.Cert.Raw, Publisher: publisher, Created: time.Now().UTC()}
}
