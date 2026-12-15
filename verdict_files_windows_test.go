//go:build windows

package identity

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// trustedStub answers a trusted Code, or fail's error while fail is set.
func trustedStub(fail *atomic.Bool) func(windows.Handle, string, *Options) (Code, Proof, error) {
	return func(windows.Handle, string, *Options) (Code, Proof, error) {
		if fail != nil && fail.Load() {
			return Code{}, ProofNone, errors.New("revoked")
		}
		return Code{Trusted: true, Subject: "Example Publisher"}, ProofBound, nil
	}
}

func codeOf(t *testing.T, p *Peer) Code {
	t.Helper()
	code, proof := p.Code.Get()
	if proof < ProofInvalid {
		t.Fatalf("code %v was not verified", p.Code)
	}
	return code
}

// A second process started from the same unchanged file takes the first
// one's valid verdict, with its original time, without verifying again.
func TestValidVerdictIsKeptPerFileAndChangeNumber(t *testing.T) {
	count := countVerifications(t, trustedStub(nil))
	program := fingerprintProgram(t)
	if !codeOf(t, connectFrom(t, program)).Trusted {
		t.Fatal("the stub's verdict is not trusted")
	}
	if got := codeOf(t, connectFrom(t, program)); !got.Trusted || got.Subject != "Example Publisher" {
		t.Fatalf("second process code %+v", got)
	}
	if n := count.Load(); n != 1 {
		t.Fatalf("two processes of one file verified %d times, want 1", n)
	}
}

// An untrusted verdict is never kept by file.
func TestNotValidVerdictIsNotKeptPerFile(t *testing.T) {
	count := countVerifications(t, func(windows.Handle, string, *Options) (Code, Proof, error) {
		return Code{}, ProofInvalid, nil
	})
	program := fingerprintProgram(t)
	connectFrom(t, program)
	connectFrom(t, program)
	if n := count.Load(); n != 2 {
		t.Fatalf("two processes with a not-valid verdict verified %d times, want 2", n)
	}
}

// In its refresh window a kept verdict answers no new process: the next one
// verifies, and a failed verification leaves nothing kept.
func TestKeptVerdictRefreshFailureRemovesIt(t *testing.T) {
	var fail atomic.Bool
	count := countVerifications(t, trustedStub(&fail))
	base := time.Now()
	var offset atomic.Int64
	previous := codeVerdictNow
	codeVerdictNow = func() time.Time { return base.Add(time.Duration(offset.Load())) }
	t.Cleanup(func() { codeVerdictNow = previous })
	program := fingerprintProgram(t)
	connectFrom(t, program)
	fail.Store(true)
	offset.Store(int64(codeVerdictLifetime - codeVerdictRefreshAhead/2))
	if code, _ := connectFrom(t, program).Code.Get(); code.Trusted {
		t.Fatal("a process in the refresh window was answered from the kept verdict")
	}
	if n := count.Load(); n != 2 {
		t.Fatalf("verified %d times, want 2", n)
	}
	fileVerdicts.Lock()
	kept := len(fileVerdicts.entries)
	fileVerdicts.Unlock()
	if kept != 0 {
		t.Fatal("a failed verification left a verdict kept")
	}
}

// Past its lifetime a kept verdict is gone and the next process verifies.
func TestKeptVerdictEndsAtItsLifetime(t *testing.T) {
	count := countVerifications(t, trustedStub(nil))
	base := time.Now()
	var offset atomic.Int64
	previous := codeVerdictNow
	codeVerdictNow = func() time.Time { return base.Add(time.Duration(offset.Load())) }
	t.Cleanup(func() { codeVerdictNow = previous })
	program := fingerprintProgram(t)
	connectFrom(t, program)
	offset.Store(int64(codeVerdictLifetime))
	connectFrom(t, program)
	if n := count.Load(); n != 2 {
		t.Fatalf("verified %d times across the lifetime, want 2", n)
	}
}
