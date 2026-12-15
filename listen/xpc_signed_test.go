//go:build darwin && cgo

package listen

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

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
}
