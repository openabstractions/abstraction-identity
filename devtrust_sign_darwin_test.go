//go:build darwin

package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// devSignScript makes a self-signed code-signing identity named $OA_TEST_TAG
// in a new keychain in $OA_DIR, puts that keychain on the user search list
// for the signing step only, signs $OA_DIR/prog with it and deletes the
// keychain, restoring the search list.
const devSignScript = `set -eu
cd "$OA_DIR"
KC="$OA_DIR/$OA_TEST_TAG.keychain-db"
PW=$(openssl rand -hex 16)
OLD=$(security list-keychains -d user | tr -d '"' | xargs)
cleanup() { status=$?; security list-keychains -d user -s $OLD; security delete-keychain "$KC" 2>/dev/null || true; exit $status; }
trap cleanup EXIT
printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,codeSigning\n' > ext.cnf
openssl req -x509 -newkey rsa:3072 -nodes -keyout k.pem -out c.pem -days 1 -subj "/CN=$OA_TEST_TAG" -extensions v3 -config ext.cnf 2>/dev/null
openssl pkcs12 -export -inkey k.pem -in c.pem -out id.p12 -passout pass:$PW -legacy 2>/dev/null || openssl pkcs12 -export -inkey k.pem -in c.pem -out id.p12 -passout pass:$PW
rm -f k.pem
security create-keychain -p "$PW" "$KC"
security unlock-keychain -p "$PW" "$KC"
security import id.p12 -k "$KC" -P "$PW" -T /usr/bin/codesign >/dev/null
rm -f id.p12
security list-keychains -d user -s "$KC" $OLD
security set-key-partition-list -S apple-tool:,apple: -s -k "$PW" "$KC" >/dev/null
HASH=$(openssl x509 -in c.pem -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)
for f in ${OA_FILES:-prog}; do
  codesign -f -s "$HASH" --keychain "$KC" --timestamp=none -i "$OA_IDENT" ${OA_SIGN_OPTIONS:-} "$f"
done
`

// devSignedProgram signs a copy of /bin/echo with a new oa-test identity
// and returns it with the certificate DER. The identity's keychain is gone
// when it returns.
func devSignedProgram(t *testing.T, ident string) (string, []byte) {
	t.Helper()
	var tag [6]byte
	if _, err := rand.Read(tag[:]); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	data, err := os.ReadFile("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "prog")
	if err := os.WriteFile(prog, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/bin/bash", "-c", devSignScript)
	cmd.Env = append(os.Environ(), "OA_DIR="+dir, "OA_TEST_TAG=oa-test-"+hex.EncodeToString(tag[:]), "OA_IDENT="+ident)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("no codesign identity here: %v %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "c.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("no certificate")
	}
	return prog, block.Bytes
}

func codesignMeets(t *testing.T, prog, requirement string) bool {
	t.Helper()
	return exec.CommandContext(t.Context(), "/usr/bin/codesign", "-v", "-R="+requirement, prog).Run() == nil
}

// The requirement for a listed key is one macOS accepts for code that key
// signed with that identifier, and refuses for another identifier or a
// program another key signed.
func TestDevKeyRequirementMatchesTheSigningKey(t *testing.T) {
	prog, der := devSignedProgram(t, "org.example.devtool")
	other, otherDER := devSignedProgram(t, "org.example.devtool")
	key := DevKey{Platform: "darwin", PublicKey: der, Publisher: "openabstractions-release", Created: time.Now().UTC()}
	requirement, ok := DevKeyRequirement(key, "org.example.devtool", time.Now())
	if !ok || !strings.Contains(requirement, "certificate leaf = H") {
		t.Fatalf("requirement %q %v", requirement, ok)
	}
	if !codesignMeets(t, prog, requirement) {
		t.Fatalf("the key's own program does not meet %q", requirement)
	}
	if codesignMeets(t, other, requirement) {
		t.Fatal("a program another key signed meets the requirement")
	}
	if wrong, _ := DevKeyRequirement(key, "org.example.other", time.Now()); codesignMeets(t, prog, wrong) {
		t.Fatal("another identifier meets the requirement")
	}
	if _, ok := DevKeyRequirement(key, "org.example.devtool", time.Now().AddDate(0, 0, 3)); ok {
		t.Fatal("an expired certificate gives a requirement")
	}
	if _, ok := DevKeyRequirement(DevKey{Platform: "windows", PublicKey: otherDER}, "org.example.devtool", time.Now()); ok {
		t.Fatal("a Windows key gives a macOS requirement")
	}
}
