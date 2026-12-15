package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// MaxDetachedSignatureBytes bounds a <file>.p7s.
const MaxDetachedSignatureBytes = 64 << 10

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256RSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidECDSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsEncapContent struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo cmsEncapContent
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue   `asn1:"optional,tag:1"`
	SignerInfos      []asn1.RawValue `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

// VerifyDetachedSignature checks p7s, a detached CMS signature, against
// digest, the SHA-256 of the signed bytes, and is the signer's certificate.
// It accepts two forms of one shape: SignedData over detached id-data content, one
// SignerInfo naming a certificate the message carries by issuer and serial,
// SHA-256, and an RSA (2048 bits or more) or ECDSA signature. The signature
// is over signed attributes holding one contentType of id-data and one
// messageDigest equal to digest (openssl cms), or, when there are no signed
// attributes, over digest itself (signtool /p7). Every other input is an
// error. In the form without signed attributes, content whose first byte,
// first, is 0x31 (a DER SET, the form of an attribute list) is refused. It
// checks no trust: the caller decides whether the certificate
// counts.
func VerifyDetachedSignature(p7s []byte, digest [32]byte, first byte) (*x509.Certificate, error) {
	if len(p7s) == 0 || len(p7s) > MaxDetachedSignatureBytes {
		return nil, fmt.Errorf("cms: signature has %d bytes, want 1 to %d", len(p7s), MaxDetachedSignatureBytes)
	}
	var ci cmsContentInfo
	if rest, err := asn1.Unmarshal(p7s, &ci); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("cms: content info: %v", errOrTrailing(err))
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("cms: content type %v is not signed data", ci.ContentType)
	}
	var sd cmsSignedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("cms: signed data: %v", errOrTrailing(err))
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidData) {
		return nil, fmt.Errorf("cms: encapsulated content type %v is not data", sd.EncapContentInfo.EContentType)
	}
	if len(sd.EncapContentInfo.EContent.FullBytes) != 0 {
		return nil, errors.New("cms: signature carries its content; want a detached signature")
	}
	if len(sd.SignerInfos) != 1 {
		return nil, fmt.Errorf("cms: %d signer infos, want 1", len(sd.SignerInfos))
	}
	var si cmsSignerInfo
	if rest, err := asn1.Unmarshal(sd.SignerInfos[0].FullBytes, &si); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("cms: signer info: %v", errOrTrailing(err))
	}
	if si.Version != 1 || si.SID.Class != asn1.ClassUniversal || si.SID.Tag != asn1.TagSequence {
		return nil, errors.New("cms: signer is not named by issuer and serial")
	}
	if !si.DigestAlgorithm.Algorithm.Equal(oidSHA256) {
		return nil, fmt.Errorf("cms: digest algorithm %v is not SHA-256", si.DigestAlgorithm.Algorithm)
	}
	var sid cmsIssuerAndSerial
	if rest, err := asn1.Unmarshal(si.SID.FullBytes, &sid); err != nil || len(rest) != 0 || sid.Serial == nil {
		return nil, fmt.Errorf("cms: signer id: %v", errOrTrailing(err))
	}
	cert, err := cmsSignerCertificate(sd.Certificates, sid)
	if err != nil {
		return nil, err
	}
	algo, err := cmsSignatureAlgorithm(si.SignatureAlgorithm.Algorithm, cert)
	if err != nil {
		return nil, err
	}
	if len(si.SignedAttrs.FullBytes) == 0 {
		// signtool's form: the signature is over the content's digest.
		if first == 0x31 {
			return nil, errors.New("cms: content that starts as a DER SET needs signed attributes")
		}
		if err := checkDigestSignature(cert, digest, si.Signature); err != nil {
			return nil, fmt.Errorf("cms: signature: %w", err)
		}
		return cert, nil
	}
	if err := checkSignedAttributes(si.SignedAttrs.Bytes, digest); err != nil {
		return nil, err
	}
	// The signature covers the attributes encoded as a SET OF, the
	// universal SET tag in place of the implicit [0].
	signed := append([]byte(nil), si.SignedAttrs.FullBytes...)
	signed[0] = 0x31
	if err := cert.CheckSignature(algo, signed, si.Signature); err != nil {
		return nil, fmt.Errorf("cms: signature: %w", err)
	}
	return cert, nil
}

func errOrTrailing(err error) error {
	if err != nil {
		return err
	}
	return errors.New("trailing bytes")
}

// cmsSignerCertificate is the certificate of certs that sid names.
func cmsSignerCertificate(certs asn1.RawValue, sid cmsIssuerAndSerial) (*x509.Certificate, error) {
	rest := certs.Bytes
	for len(rest) > 0 {
		var raw asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &raw)
		if err != nil {
			return nil, fmt.Errorf("cms: certificates: %w", err)
		}
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
			continue
		}
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			// A certificate this package cannot parse is not the signer's
			// as far as it can tell; the signer's own must parse.
			continue
		}
		if cert.SerialNumber.Cmp(sid.Serial) == 0 && bytes.Equal(cert.RawIssuer, sid.Issuer.FullBytes) {
			return cert, nil
		}
	}
	return nil, errors.New("cms: the signer's certificate is not in the signature")
}

// checkSignedAttributes checks that attrs, the contents of the signed
// attribute set, hold exactly one contentType of id-data and exactly one
// messageDigest equal to digest.
func checkSignedAttributes(attrs []byte, digest [32]byte) error {
	var contentTypes, digests int
	rest := attrs
	for len(rest) > 0 {
		var a cmsAttribute
		var err error
		rest, err = asn1.Unmarshal(rest, &a)
		if err != nil {
			return fmt.Errorf("cms: signed attribute: %w", err)
		}
		switch {
		case a.Type.Equal(oidContentType):
			contentTypes++
			var v asn1.ObjectIdentifier
			if r, err := asn1.Unmarshal(a.Values.Bytes, &v); err != nil || len(r) != 0 || !v.Equal(oidData) {
				return errors.New("cms: contentType attribute is not one id-data")
			}
		case a.Type.Equal(oidMessageDigest):
			digests++
			var v []byte
			if r, err := asn1.Unmarshal(a.Values.Bytes, &v); err != nil || len(r) != 0 {
				return errors.New("cms: messageDigest attribute is not one octet string")
			}
			if !bytes.Equal(v, digest[:]) {
				return errors.New("cms: messageDigest differs from the file's SHA-256")
			}
		}
	}
	if contentTypes != 1 || digests != 1 {
		return fmt.Errorf("cms: %d contentType and %d messageDigest attributes, want 1 of each", contentTypes, digests)
	}
	return nil
}

// cmsSignatureAlgorithm is the x509 algorithm for a SignerInfo signature
// algorithm and the signer's key, refusing every pairing beyond SHA-256
// with RSA of 2048 bits or more, or with ECDSA.
func cmsSignatureAlgorithm(oid asn1.ObjectIdentifier, cert *x509.Certificate) (x509.SignatureAlgorithm, error) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if (oid.Equal(oidRSA) || oid.Equal(oidSHA256RSA)) && key.N.BitLen() >= 2048 {
			return x509.SHA256WithRSA, nil
		}
	case *ecdsa.PublicKey:
		if oid.Equal(oidECDSASHA256) || oid.Equal(oidECPublicKey) {
			return x509.ECDSAWithSHA256, nil
		}
	}
	return 0, fmt.Errorf("cms: signature algorithm %v with a %T key is not accepted", oid, cert.PublicKey)
}

// checkDigestSignature checks sig, made by cert's key over the SHA-256
// digest, with PKCS #1 v1.5 for RSA and ASN.1 ECDSA.
func checkDigestSignature(cert *x509.Certificate, digest [32]byte, sig []byte) error {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig)
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(key, digest[:], sig) {
			return nil
		}
		return errors.New("ECDSA verification failed")
	}
	return fmt.Errorf("%T key", cert.PublicKey)
}
