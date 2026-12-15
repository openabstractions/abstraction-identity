//go:build oa_identitytest && windows

package listen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

const testDevPublisher = "openabstractions-release"

// testRuntimePublisher accepts a development key the machine's trust list
// holds for testDevPublisher, and the release subject testRelease names.
func testRuntimePublisher(ev identity.ImageEvidence) bool {
	if ev.Code.DevPublisher != "" {
		_, listed := identity.PublisherOfCode(ev.Code, ev.Proof)
		return listed && ev.Code.DevPublisher == testDevPublisher
	}
	return ev.Proof == identity.ProofBound && ev.Code.Trusted && ev.Code.Organization == testRelease.Organization
}

var testRelease = identity.Code{Organization: "Open Source Developer", CommonName: "Open Source Developer Test", Country: "LV"}

func testImageHash(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// An installed lookup refuses an unsigned runtime in a folder its user can
// change, and names the program and the reason.
func TestInstalledLookupRefusesUnsignedRuntime(t *testing.T) {
	useTestRuntimePublisher(t)
	exe, _ := os.Executable()
	err := runtimeExchange(t, true)
	if !errors.Is(err, ErrServerUntrusted) || !errors.Is(err, identity.ErrRuntimeUnsigned) || !strings.Contains(err.Error(), exe) {
		t.Fatalf("want an unsigned-runtime refusal naming %s: %v", exe, err)
	}
	// A client of the previous version sets no RuntimeSigned and connects
	// to the same runtime as before.
	if err := runtimeExchange(t, false); err != nil {
		t.Fatalf("a lookup without RuntimeSigned was refused: %v", err)
	}
}

// A runtime signed with a development key the trust list holds for the
// runtime's publisher connects; the same key off the list refuses.
func TestInstalledLookupAcceptsDevKeyRuntime(t *testing.T) {
	useTestRuntimePublisher(t)
	key := strings.Repeat("c", 64)
	identity.IdentityTestDevTrust(t, []identity.DevKey{{KeyID: key, Publisher: testDevPublisher}})
	identity.IdentityTestTrust(t, map[string]identity.Code{testImageHash(t): {DevKeyID: key, DevPublisher: testDevPublisher, Product: "Runtime"}})
	if err := runtimeExchange(t, true); err != nil {
		t.Fatalf("a development-key runtime was refused: %v", err)
	}
}

// A runtime of the previous version, signed by the release signer, connects
// to a new client.
func TestInstalledLookupAcceptsPreviousReleaseRuntime(t *testing.T) {
	useTestRuntimePublisher(t)
	identity.IdentityTestTrust(t, map[string]identity.Code{testImageHash(t): testRelease})
	if err := runtimeExchange(t, true); err != nil {
		t.Fatalf("a release-signed runtime was refused: %v", err)
	}
}

// Without internet no revocation answer is cached: the signature decides at
// once, and a known revocation refuses.
func TestInstalledLookupDecidesWithoutRevocationAnswer(t *testing.T) {
	useTestRuntimePublisher(t)
	signed := testRelease
	signed.Trusted = true
	verifyHeldRuntime = func(*os.File) (identity.Code, identity.Proof, bool, error) {
		return signed, identity.ProofBound, true, nil
	}
	t.Cleanup(func() { verifyHeldRuntime = identity.VerifyHeldFileCachedRevocation })
	if err := runtimeExchange(t, true); err != nil {
		t.Fatalf("an uncached revocation refused the runtime: %v", err)
	}
	verifyHeldRuntime = func(*os.File) (identity.Code, identity.Proof, bool, error) {
		return identity.Code{Status: "the signer's certificate was revoked"}, identity.ProofInvalid, false, nil
	}
	if err := runtimeExchange(t, true); !errors.Is(err, ErrServerUntrusted) || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("a revoked runtime connected: %v", err)
	}
}

// A runtime that is being updated keeps its verdict for its process
// instance: a call made while its file changes does not check again.
func TestInstalledLookupKeepsVerdictWhileRuntimeUpdates(t *testing.T) {
	useTestRuntimePublisher(t)
	identity.IdentityTestTrust(t, map[string]identity.Code{testImageHash(t): testRelease})
	if err := runtimeExchange(t, true); err != nil {
		t.Fatal(err)
	}
	checks := 0
	verifyHeldRuntime = func(*os.File) (identity.Code, identity.Proof, bool, error) {
		checks++
		return identity.Code{}, identity.ProofNone, false, context.Canceled
	}
	t.Cleanup(func() { verifyHeldRuntime = identity.VerifyHeldFileCachedRevocation })
	if err := runtimeExchangeAgain(t, true); err != nil || checks != 0 {
		t.Fatalf("the same runtime instance was checked again (%d): %v", checks, err)
	}
}

// A development build is judged by the rule activation uses. On a developer
// machine the signature check reads an intact development signature as
// unsigned: an unsigned runtime in a folder its user can change refuses, and
// one in an administrator-owned folder connects.
// A signature that still reads an untrusted root refuses with Developer Mode
// on or off, and names why.
func TestInstalledLookupJudgesDevelopmentBuildByActivationsRule(t *testing.T) {
	useTestRuntimePublisher(t)
	exe, _ := os.Executable()
	verifyHeldRuntime = func(*os.File) (identity.Code, identity.Proof, bool, error) {
		return identity.Code{Status: identity.StatusDeveloperMachine, DevMachine: true}, identity.ProofUnsigned, false, nil
	}
	t.Cleanup(func() { verifyHeldRuntime = identity.VerifyHeldFileCachedRevocation })
	identity.IdentityTestDeveloperMachine(t, true, filepath.Dir(exe), func(string) error { return nil })
	if err := runtimeExchange(t, true); !errors.Is(err, identity.ErrRuntimeUnsigned) {
		t.Fatalf("a development build in a folder its user can change connected: %v", err)
	}
	machineOwned := runtimeMachineOwned
	t.Cleanup(func() { runtimeMachineOwned = machineOwned })
	runtimeMachineOwned = func(string) error { return nil }
	if err := runtimeExchange(t, true); err != nil {
		t.Fatalf("a development build in Developer Mode in an administrator-owned folder was refused: %v", err)
	}
	runtimeMachineOwned = machineOwned
	verifyHeldRuntime = func(*os.File) (identity.Code, identity.Proof, bool, error) {
		return identity.Code{Status: identity.StatusUntrustedRoot}, identity.ProofInvalid, false, nil
	}
	if err := runtimeExchange(t, true); !errors.Is(err, ErrServerUntrusted) || !strings.Contains(err.Error(), "untrusted root") {
		t.Fatalf("an untrusted root connected in Developer Mode: %v", err)
	}
	identity.IdentityTestDeveloperMachine(t, false, filepath.Dir(exe), func(string) error { return nil })
	if err := runtimeExchange(t, true); !errors.Is(err, ErrServerUntrusted) || !strings.Contains(err.Error(), "Developer Mode") && !strings.Contains(err.Error(), "untrusted root") {
		t.Fatalf("a development build outside Developer Mode connected: %v", err)
	}
}

func useTestRuntimePublisher(t *testing.T) {
	SetRuntimePublisher(testRuntimePublisher)
	t.Cleanup(func() { SetRuntimePublisher(nil) })
}
