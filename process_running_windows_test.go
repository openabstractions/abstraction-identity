package identity

import (
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// An ended process that another program still holds is not running.
func TestAnEndedProcessWithAnOpenHandleIsNotRunning(t *testing.T) {
	child := exec.Command("cmd.exe", "/d", "/c", "pause")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	held, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(held)
	instance, err := processInstance(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if !ProcessInstanceRunning(instance) {
		t.Fatal("a running process reads as ended")
	}
	//unchecked: cmd's pause ends when its input closes.
	_ = stdin.Close()
	//unchecked: the exit code of pause says nothing here.
	_ = child.Wait()
	if _, err := processInstance(child.Process.Pid); err != nil {
		t.Fatal("the held process no longer reads, so the test proves nothing:", err)
	}
	if ProcessInstanceRunning(instance) {
		t.Fatal("an ended process counts as running while a handle is open")
	}
}
