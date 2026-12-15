//go:build darwin && cgo

package listen

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// skipUnsignedXPC skips a test whose peer proof needs the runtime,
// library-validation signed test binary scripts/gotest.py runs, or whose
// fixture needs the account's gui launchd domain, which a login over ssh
// lacks while no one of this account is signed in at the screen.
func skipUnsignedXPC(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot name the test binary: %v", err)
	}
	out, err := exec.Command("/usr/bin/codesign", "-dv", "--verbose=4", exe).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "runtime") || !strings.Contains(string(out), "library-validation") {
		t.Skipf("XPC peer proof needs a runtime,library signed test binary (scripts/gotest.py); this one is not signed that way: %s", out)
	}
	if out, err := exec.Command("/bin/launchctl", "print", "gui/"+strconv.Itoa(os.Getuid())).CombinedOutput(); err != nil {
		t.Skipf("the launchd fixture needs a signed-in screen session of this account: gui domain: %v %s", err, strings.TrimSpace(string(out)))
	}
}
