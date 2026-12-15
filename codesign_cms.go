package identity

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// DetachedSignatureSuffix names a program's detached CMS signature file,
// <program>.p7s, beside the program.
const DetachedSignatureSuffix = ".p7s"

// releaseSigner is the anchor SetReleaseSigner gives.
type releaseSigner struct {
	roots   *x509.CertPool
	subject []byte
}

var release struct {
	sync.Mutex
	signer *releaseSigner
	gen    uint64
}

// SetReleaseSigner names the certificate authority that issues the
// runtime's release certificate, and the DER subject that certificate
// carries. A detached signature counts as a release signature when its
// leaf chains to ca alone, with code-signing usage and valid now, and its
// subject is byte for byte subject. No system roots and no revocation are
// consulted. A nil ca removes the anchor.
func SetReleaseSigner(ca []*x509.Certificate, subject []byte) {
	release.Lock()
	defer release.Unlock()
	release.gen++
	if len(ca) == 0 || len(subject) == 0 {
		release.signer = nil
		return
	}
	pool := x509.NewCertPool()
	for _, c := range ca {
		pool.AddCert(c)
	}
	release.signer = &releaseSigner{roots: pool, subject: bytes.Clone(subject)}
}

func currentReleaseSigner() (*releaseSigner, uint64) {
	release.Lock()
	defer release.Unlock()
	return release.signer, release.gen
}

// detachedVerdict is one cached verdict of a detached signature.
type detachedVerdict struct {
	code  Code
	proof Proof
	leaf  []byte
	until time.Time // the signer certificate's end; zero for an unsigned verdict
}

var detachedCache fileCache[detachedVerdict]

// statusUnlistedSigner is the status of an intact signature whose
// certificate the machine does not trust.
const statusUnlistedSigner = "signed by a certificate this machine does not trust"

// detachedCode is the Code of the program image, held open, whose
// file name is name, and whose detached signature is the file at sigPath.
// A listed development certificate stands as its publisher, OA's release
// certificate as its subject; any other signer, an unreadable or malformed
// signature and a changed image read as unsigned. The product is the file
// name. The verdict is cached by the image's stamp, the signature's stamp,
// the trust list's generation and the release anchor's.
func detachedCode(image *os.File, name, sigPath string, now time.Time) (Code, Proof) {
	code, proof, _ := detachedCodeLeaf(image, name, sigPath, now)
	return code, proof
}

// DetachedCode is the Code of the program file held open as image, whose
// path is program, checked against its detached signature program.p7s as
// a Linux peer's image is, and the signer's certificate DER when the
// signature stands.
func DetachedCode(image *os.File, program string) (Code, Proof, []byte) {
	return detachedCodeLeaf(image, filepath.Base(program), program+DetachedSignatureSuffix, time.Now())
}

// DetachedSignedBy reports that sig is a detached signature over content
// by the certificate whose DER is leaf.
func DetachedSignedBy(content, sig, leaf []byte) bool {
	first := byte(0)
	if len(content) > 0 {
		first = content[0]
	}
	cert, err := VerifyDetachedSignature(sig, sha256.Sum256(content), first)
	return err == nil && len(leaf) > 0 && string(cert.Raw) == string(leaf)
}

func detachedCodeLeaf(image *os.File, name, sigPath string, now time.Time) (Code, Proof, []byte) {
	code, proof, leaf, err := detachedCodeRead(image, name, sigPath, now, false)
	if err != nil {
		return Code{Status: err.Error()}, ProofUnsigned, nil
	}
	return code, proof, leaf
}

// detachedCodeRead is detachedCodeLeaf with every read that failed as its
// error: the image's stamp or bytes, or a signature file that exists. A
// missing signature, a malformed or foreign one and changed bytes are
// verdicts. The image is read through a section reader, so its file offset
// stays where it was. With held, an image whose stamp changed during the
// read is an error too; otherwise its verdict stands uncached.
func detachedCodeRead(image *os.File, name, sigPath string, now time.Time, held bool) (Code, Proof, []byte, error) {
	imageStamp, info, err := fileStamp(image)
	if err != nil {
		return Code{}, ProofNone, nil, fmt.Errorf("the image's stamp could not be read: %w", err)
	}
	sig, sigStamp, err := readSignatureFile(sigPath)
	if os.IsNotExist(err) {
		return Code{Status: StatusNoSignature}, ProofUnsigned, nil, nil
	}
	if err != nil {
		slog.Info("identity: detached signature unreadable", "signature", sigPath, "error", err)
		return Code{}, ProofNone, nil, fmt.Errorf("the signature could not be read: %w", err)
	}
	_, keysGen := DevTrustKeys()
	anchor, anchorGen := currentReleaseSigner()
	key := imageStamp + "#" + sigStamp + "#" + strconv.FormatUint(keysGen, 10) + "#" + strconv.FormatUint(anchorGen, 10) + "#" + name
	if v, ok := detachedCache.get(key); ok && (v.until.IsZero() || !now.After(v.until)) {
		return v.code, v.proof, v.leaf, nil
	}
	content := io.NewSectionReader(image, 0, info.Size())
	h := sha256.New()
	var first [1]byte
	n, err := io.ReadFull(content, first[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return Code{}, ProofNone, nil, fmt.Errorf("the image could not be read: %w", err)
	}
	h.Write(first[:n])
	if _, err := io.Copy(h, content); err != nil {
		return Code{}, ProofNone, nil, fmt.Errorf("the image could not be read: %w", err)
	}
	var digest [32]byte
	h.Sum(digest[:0])
	code, proof, leaf := detachedVerdictOf(sig, digest, first[0], name, anchor, now)
	var until time.Time
	if leaf != nil {
		if cert, err := x509.ParseCertificate(leaf); err == nil {
			until = cert.NotAfter
		}
	}
	stamp, _, err := fileStamp(image)
	if err != nil || stamp != imageStamp {
		if held {
			return Code{}, ProofNone, nil, errors.Join(errors.New("the image changed while it was read"), err)
		}
		return code, proof, leaf, nil
	}
	detachedCache.put(key, detachedVerdict{code, proof, leaf, until})
	return code, proof, leaf, nil
}

// detachedVerdictOf places a verified detached signature on the ladder.
func detachedVerdictOf(sig []byte, digest [32]byte, first byte, name string, anchor *releaseSigner, now time.Time) (Code, Proof, []byte) {
	cert, err := VerifyDetachedSignature(sig, digest, first)
	if err != nil {
		slog.Info("identity: detached signature refused", "program", name, "error", err)
		return Code{Status: err.Error()}, ProofUnsigned, nil
	}
	if key, ok := listedDevKey(cert.Raw, now); ok {
		// The certificate's own names are the developer's choice, and a
		// release signer's names would match them. The signer names come
		// from the list entry's publisher instead.
		pub := DevPublisherSubjectPrefix + key.Publisher
		return Code{Trusted: true, Status: "valid", Subject: pub, Issuer: pub, CommonName: pub, DevKeyID: key.KeyID, DevPublisher: key.Publisher, Product: name}, ProofBound, cert.Raw
	}
	if anchor != nil && bytes.Equal(cert.RawSubject, anchor.subject) {
		_, err := cert.Verify(x509.VerifyOptions{Roots: anchor.roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
		if err == nil {
			code := Code{Trusted: true, Status: "valid", Subject: cert.Subject.String(), Issuer: cert.Issuer.String(), Product: name, OriginalName: name}
			if n, ok := subjectSigner(cert.RawSubject); ok {
				code.Organization, code.CommonName, code.Country, code.SerialNumber = n.organization, n.commonName, n.country, n.serialNumber
				code.Jurisdiction, code.State, code.Locality = n.jurisdiction, n.state, n.locality
			}
			return code, ProofBound, cert.Raw
		}
		slog.Info("identity: release signature does not chain to the release anchor", "program", name, "error", err)
	}
	return Code{Status: statusUnlistedSigner}, ProofUnsigned, nil
}

// readSignatureFile reads the regular file at path, at most
// MaxDetachedSignatureBytes, with its stamp. A link, a named pipe or any
// other file that is not regular reads as no signature, and is never read.
func readSignatureFile(path string) ([]byte, string, error) {
	if !filepath.IsAbs(path) {
		return nil, "", os.ErrNotExist
	}
	f, err := openDetachedSignature(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	stamp, info, err := fileStamp(f)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", os.ErrNotExist
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxDetachedSignatureBytes+1))
	if err != nil {
		return nil, "", err
	}
	return raw, stamp, nil
}
