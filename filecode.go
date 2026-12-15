package identity

import (
	"errors"
	"os"
)

// ErrNotLocalFile is VerifyFile's refusal of a path it will not verify: a
// relative, unclean, UNC or device path, a mapped network drive, or a local
// path whose junction or link leads to one. Opening a network path to show a
// publisher could reach another machine.
var ErrNotLocalFile = errors.New("identity: not an absolute path on a local drive")

// VerifyFile verifies the code signature of the program file at path, as it
// is now, and reports who signed it (ID-W4). It is display and policy
// evidence about a file; a Peer's Code is the evidence about the program a
// connection is running.
//
// On Windows the path must be an absolute, clean path on a lettered drive
// that is neither remote nor absent, or VerifyFile returns ErrNotLocalFile
// without opening it; a junction or link leading off such a drive returns
// ErrNotLocalFile after the open and before verification. The file is held
// without write sharing for the verification, so a file another handle holds
// open for writing returns a sharing violation. The accepted native trust state
// supplies the signer, and the file the handle names
// must still be at path afterwards, or VerifyFile returns an error. Code and Proof
// follow a peer's Authenticode rungs: a file Windows accepted is ProofBound
// with Trusted set, Subject and Issuer name an embedded signer, and Catalog
// is set when the signature came from a system catalog. Every other platform
// returns ErrUnimplemented (ID-E4).
func VerifyFile(path string, opts *Options) (Code, Proof, error) {
	return verifyPathFile(path, opts)
}

// SignerKeys are the keys of the accepted embedded signer. Publisher is
// P-06's publisher key, the SHA-256 of the leaf's DER subject. Issuer is the
// issuer key, "authenticode-issuer-dn-sha256:<hex>", the SHA-256 of the
// leaf's DER issuer name. Both are empty for an untrusted or catalog-signed
// image and outside a machine root.
type SignerKeys struct {
	Publisher, Issuer string
}

// VerifyFilePublisher uses VerifyFile's held native verification and also copies
// P-06's opaque publisher key from the accepted embedded signer's DER subject.
// The key is empty for an untrusted, catalog-signed or unsupported image. Code,
// Proof, Options and native FFI layouts retain their existing representation.
func VerifyFilePublisher(path string, opts *Options) (Code, Proof, string, error) {
	var keys SignerKeys
	code, proof, err := verifyPathFileCaptured(path, opts, &keys)
	return code, proof, keys.Publisher, err
}

// VerifyHeldFile is VerifyFile for a regular file the caller already holds
// open: it verifies the file f's handle names, read through that handle, so
// the verdict is about the held bytes and no other file a path could name
// later. The caller's open decides who else may write, rename or delete the
// file meanwhile. The handle's final path must meet VerifyFile's local-drive
// rule, or the answer is ErrNotLocalFile. On macOS the Security framework
// checks the held file and a team names the code only when Apple anchors
// it; Linux reads the detached signature. Every other platform returns
// ErrUnimplemented (ID-E4).
func VerifyHeldFile(f *os.File, opts *Options) (Code, Proof, error) {
	return verifyHeldFileCaptured(f, opts, nil)
}

// VerifyHeldFilePublisher is VerifyHeldFile that also copies P-06's opaque
// publisher key from the accepted embedded signer's DER subject, from the same
// trust check of the same held handle; it opens no path. The key is empty for
// an error, an untrusted, catalog-signed or unsupported image. Code, Proof,
// Options and native FFI layouts retain their existing representation. Every
// other platform returns ErrUnimplemented (ID-E4) and an empty key.
func VerifyHeldFilePublisher(f *os.File, opts *Options) (Code, Proof, string, error) {
	var keys SignerKeys
	code, proof, err := verifyHeldFileCaptured(f, opts, &keys)
	return code, proof, keys.Publisher, err
}

// VerifyHeldFileSigner is VerifyHeldFilePublisher that gives both keys of
// the same accepted signer as one value, under the same machine-root rule.
// The keys are a
// separate output beside Code: a kept Code compares as before.
func VerifyHeldFileSigner(f *os.File, opts *Options) (Code, Proof, SignerKeys, error) {
	var keys SignerKeys
	code, proof, err := verifyHeldFileCaptured(f, opts, &keys)
	return code, proof, keys, err
}
