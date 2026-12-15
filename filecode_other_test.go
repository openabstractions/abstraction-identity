//go:build !windows

package identity

import (
	"errors"
	"runtime"
	"testing"
)

// TestVerifyFileIsUnimplementedOffWindows asserts ID-W4's platform rule
// through ID-E4: no portable fallback answers for a file signature.
func TestVerifyFileIsUnimplementedOffWindows(t *testing.T) {
	code, proof, err := VerifyFile("/usr/bin/env", nil)
	if !errors.Is(err, ErrUnimplemented) || proof != ProofNone || code != (Code{}) {
		t.Fatalf("VerifyFile = %+v %v %v", code, proof, err)
	}
}

func TestVerifyHeldFilePublisherIsUnimplementedOffWindows(t *testing.T) {
	switch runtime.GOOS {
	case "linux":
		t.Skip("Linux verifies a held file by its detached signature")
	case "darwin":
		t.Skip("macOS verifies a held file by its code signature")
	}
	code, proof, key, err := VerifyHeldFilePublisher(nil, nil)
	if !errors.Is(err, ErrUnimplemented) || proof != ProofNone || code != (Code{}) || key != "" {
		t.Fatalf("VerifyHeldFilePublisher = %+v %v %q %v", code, proof, key, err)
	}
}
