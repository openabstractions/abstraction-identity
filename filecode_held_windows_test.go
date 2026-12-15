//go:build windows

package identity

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VerifyHeldFile reads the file a held handle names with VerifyFile's
// policy: an embedded signer, a catalog signer and no signature read as
// VerifyFile reads them by path, and the verdict follows the handle after
// a rename.
func TestVerifyHeldFileReadsTheHeldFileAsVerifyFile(t *testing.T) {
	unsigned := filepath.Join(t.TempDir(), "unsigned.exe")
	if err := os.WriteFile(unsigned, []byte("MZ not a signed program"), 0o600); err != nil {
		t.Fatal(err)
	}
	git := signedGit(t)
	var gitKey string
	for _, path := range []string{git, systemPowerShell, unsigned} {
		want, wantProof, wantKey, err := VerifyFilePublisher(path, nil)
		if err != nil {
			t.Fatalf("VerifyFilePublisher(%q): %v", path, err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		got, proof, err := VerifyHeldFile(f, nil)
		captured, capturedProof, key, captureErr := VerifyHeldFilePublisher(f, nil)
		f.Close()
		if err != nil || proof != wantProof || got != want {
			t.Fatalf("VerifyHeldFile(%q) = %+v %v %v, want %+v %v", path, got, proof, err, want, wantProof)
		}
		if captureErr != nil || capturedProof != proof || captured != got || key != wantKey {
			t.Fatalf("held publisher: %+v %v %q %v, want %+v %v %q", captured, capturedProof, key, captureErr, got, proof, wantKey)
		}
		switch path {
		case git:
			if key == "" {
				t.Fatal("embedded signer had no publisher key")
			}
			gitKey = key
		case systemPowerShell:
			if !captured.Trusted || !captured.Catalog || key != "" {
				t.Fatalf("catalog verdict: %+v %v %q", captured, capturedProof, key)
			}
		case unsigned:
			if captured.Trusted || capturedProof != ProofUnsigned || key != "" {
				t.Fatalf("unsigned verdict: %+v %v %q", captured, capturedProof, key)
			}
		}
	}

	copied := filepath.Join(t.TempDir(), "copy.exe")
	data, err := os.ReadFile(git)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openSignatureFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(copied, copied+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, []byte("MZ replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, proof, err := VerifyHeldFile(f, nil); err != nil || proof != ProofBound || !code.Trusted {
		t.Fatalf("VerifyHeldFile after a rename = %+v %v %v, want the held signed file", code, proof, err)
	}
	if code, proof, key, err := VerifyHeldFilePublisher(f, nil); err != nil || proof != ProofBound || !code.Trusted || key != gitKey {
		t.Fatalf("held publisher after a rename = %+v %v %q %v, want %q", code, proof, key, err, gitKey)
	}
}

func TestVerifyHeldFilePublisherSurvivesJunctionSwap(t *testing.T) {
	path, _ := gitCopy(t)
	link := filepath.Join(t.TempDir(), "link")
	junction(t, link, filepath.Dir(path))
	alias := filepath.Join(link, filepath.Base(path))
	want, wantProof, wantKey, err := VerifyFilePublisher(path, nil)
	if err != nil || wantKey == "" {
		t.Fatalf("embedded signer: %+v %v %q %v", want, wantProof, wantKey, err)
	}
	f, err := openSignatureFile(alias)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	previous := winTrustCall
	t.Cleanup(func() { winTrustCall = previous })
	calls := 0
	winTrustCall = func(choice uint32, subject unsafe.Pointer, revocation revocationMode) (trustSigner, error) {
		calls++
		if calls != 1 || choice != windows.WTD_CHOICE_FILE || (*windows.WinTrustFileInfo)(subject).File != windows.Handle(f.Fd()) {
			t.Fatal("verification did not use only the held handle")
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(link, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(alias, []byte("MZ different file"), 0o600); err != nil {
			t.Fatal(err)
		}
		return previous(choice, subject, revocation)
	}
	got, proof, key, err := VerifyHeldFilePublisher(f, nil)
	if calls != 1 || err != nil || got != want || proof != wantProof || key != wantKey {
		t.Fatalf("held publisher after junction replacement = %+v %v %q %v, trust calls %d; want %+v %v %q", got, proof, key, err, calls, want, wantProof, wantKey)
	}
}

func TestVerifyHeldFilePublisherClearsOnRefusalAndError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inert.exe")
	if err := os.WriteFile(path, []byte("MZ inert"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openSignatureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	previousTrust, previousVersion := winTrustCall, versionSource
	t.Cleanup(func() { winTrustCall, versionSource = previousTrust, previousVersion })
	key := "authenticode-dn-sha256:" + strings.Repeat("a", 64)
	refused := true
	winTrustCall = func(choice uint32, subject unsafe.Pointer, _ revocationMode) (trustSigner, error) {
		if choice != windows.WTD_CHOICE_FILE || (*windows.WinTrustFileInfo)(subject).File != windows.Handle(f.Fd()) {
			t.Fatal("verification did not use the held handle")
		}
		if refused {
			return trustSigner{publisherKey: key}, syscall.Errno(certERevoked)
		}
		return trustSigner{publisherKey: key}, nil
	}
	if code, proof, key, err := VerifyHeldFilePublisher(f, nil); err != nil || code.Trusted || proof != ProofInvalid || key != "" {
		t.Fatalf("untrusted verification = %+v %v %q %v", code, proof, key, err)
	}
	refused = false
	versionSource = func(windows.Handle) io.ReaderAt { return failingReader{} }
	if code, proof, key, err := VerifyHeldFilePublisher(f, nil); !errors.Is(err, errUnreadable) || code != (Code{}) || proof != ProofNone || key != "" {
		t.Fatalf("failed resource read = %+v %v %q %v", code, proof, key, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if code, proof, key, err := VerifyHeldFilePublisher(f, nil); err == nil || code != (Code{}) || proof != ProofNone || key != "" {
		t.Fatalf("unnamable handle = %+v %v %q %v", code, proof, key, err)
	}
}
