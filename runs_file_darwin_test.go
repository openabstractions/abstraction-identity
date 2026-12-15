//go:build darwin && cgo

package identity

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

func TestDarwinStartedProcessRunsHeldSignedFile(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pin, err := BindStartedProcess(cmd.Process)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	same, err := os.Open("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	defer same.Close()
	if err := pin.RunsFile(same); err != nil {
		t.Fatalf("started program against its own held file: %v", err)
	}
	other, err := os.Open("/bin/cat")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := pin.RunsFile(other); !errors.Is(err, ErrNotProven) {
		t.Fatalf("started program against another held file: %v", err)
	}
}
