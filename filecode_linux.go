//go:build linux

package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var openSignatureFile = os.Open

// detachedHeldPath is the path the system names for the file f holds, which
// locates its detached signature. A file that was deleted, or whose path is
// not absolute, has no such path.
func detachedHeldPath(f *os.File) (string, error) {
	if f == nil {
		return "", errors.New("identity: no held file")
	}
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return "", fmt.Errorf("identity: the held file's path: %w", err)
	}
	if strings.HasSuffix(path, " (deleted)") || !filepath.IsAbs(path) {
		return "", fmt.Errorf("identity: the held file %q has no path", path)
	}
	return path, nil
}

// verifyHeldDetached checks the held file's bytes against the detached
// signature <path>.p7s beside the path the held file has now. A failed read
// of the image or of an existing signature is an error; no signature, a
// malformed or foreign one and changed bytes are ProofUnsigned.
func verifyHeldDetached(f *os.File, path string) (Code, Proof, error) {
	info, err := f.Stat()
	if err != nil {
		return Code{}, ProofNone, err
	}
	if !info.Mode().IsRegular() {
		return Code{}, ProofNone, fmt.Errorf("identity: %s is not a regular file", path)
	}
	code, proof, _, err := detachedCodeRead(f, filepath.Base(path), path+DetachedSignatureSuffix, time.Now(), true)
	if err != nil {
		return Code{}, ProofNone, fmt.Errorf("identity: %s: %w", path, err)
	}
	return code, proof, nil
}

// verifyOpenFile verifies the held file f opened at path; the path the
// held file has now locates its signature.
func verifyOpenFile(f *os.File, _ string, _ *Options) (Code, Proof, error) {
	path, err := detachedHeldPath(f)
	if err != nil {
		return Code{}, ProofNone, err
	}
	return verifyHeldDetached(f, path)
}

// verifyHeldFileCaptured verifies the held file f by its detached
// signature. The signer keys stay empty: a detached signature's signer is
// named by the development trust list or the release anchor, which give no
// Authenticode publisher or issuer key.
func verifyHeldFileCaptured(f *os.File, _ *Options, keys *SignerKeys) (Code, Proof, error) {
	if keys != nil {
		*keys = SignerKeys{}
	}
	path, err := detachedHeldPath(f)
	if err != nil {
		return Code{}, ProofNone, err
	}
	return verifyHeldDetached(f, path)
}

func verifyPathFile(string, *Options) (Code, Proof, error) {
	return Code{}, ProofNone, ErrUnimplemented
}

func verifyPathFileCaptured(string, *Options, *SignerKeys) (Code, Proof, error) {
	return Code{}, ProofNone, ErrUnimplemented
}

// FetchHeldFileRevocation reads revocation only on Windows.
func FetchHeldFileRevocation(*os.File) (SignerKeys, RevocationState, error) {
	return SignerKeys{}, RevocationUnknown, ErrUnimplemented
}
