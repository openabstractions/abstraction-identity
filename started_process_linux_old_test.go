//go:build linux && !go1.26

package identity

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// A build older than Go 1.26 cannot read a child's pidfd from its
// *os.Process, so a started child is refused, never bound without a proof.
func TestLinuxStartedProcessNeedsGo126(t *testing.T) {
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	pin, err := BindStartedProcess(cmd.Process)
	if !errors.Is(err, ErrNoBinding) {
		if pin != nil {
			pin.Close()
		}
		t.Fatalf("BindStartedProcess = %v, want ErrNoBinding", err)
	}
}
