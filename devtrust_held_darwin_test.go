//go:build oa_identitytest && darwin && cgo

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A copy signed with the runtime's listed development key in a home folder
// carries that key as its signer; an ad hoc copy carries none; after the
// entry leaves the list, the signed copy carries none.
func TestMacDevSignedPackageIsKin(t *testing.T) {
	signed, der := devSignedProgram(t, "org.openabstractions.engine")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "oa-dev-kin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	data, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(dir, "engine-provider")
	adhoc := filepath.Join(dir, "adhoc-provider")
	for _, p := range []string{copied, adhoc} {
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "/usr/bin/codesign", "-f", "-s", "-", "-i", "org.openabstractions.engine", adhoc).CombinedOutput(); err != nil {
		t.Fatalf("ad hoc signing: %v %s", err, out)
	}
	sum := sha256.Sum256(der)
	key := DevKey{KeyID: hex.EncodeToString(sum[:]), Platform: "darwin", PublicKey: der, Publisher: "openabstractions-dev", Created: time.Now().UTC()}
	set := IdentityTestDevTrust(t, []DevKey{key})
	devKeyOf := func(p string) string {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		code, _, err := VerifyHeldFile(f, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code.DevKeyID != "" && (!code.Trusted || code.Product != "org.openabstractions.engine") {
			t.Fatalf("%s: dev code %+v", p, code)
		}
		return code.DevKeyID
	}
	if got := devKeyOf(copied); got != key.KeyID {
		t.Fatalf("the signed copy carries %q, want the listed key", got)
	}
	if got := devKeyOf(adhoc); got != "" {
		t.Fatalf("the ad hoc copy carries %q", got)
	}
	set(nil)
	if got := devKeyOf(copied); got != "" {
		t.Fatalf("the signed copy carries %q after the entry left the list", got)
	}
}
