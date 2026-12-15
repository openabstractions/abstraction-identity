package creation

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A child's interrupt creation lies between the connection-style readings
// taken before and after it was started.
func TestChildCreationLiesBetweenReadings(t *testing.T) {
	before := time.Now()
	cmd := exec.Command(os.Getenv("ComSpec"), "/c", "exit")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	after := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(proc)
	defer cmd.Wait()
	c, err := Of(proc)
	if err != nil {
		t.Fatal(err)
	}
	if c.Interrupt == 0 {
		t.Fatal("the kernel gave no interrupt creation time")
	}
	b, ok1 := InterruptAt(before)
	a, ok2 := InterruptAt(after)
	if !ok1 || !ok2 {
		t.Fatal("no interrupt reading for time.Now")
	}
	t.Logf("before %d created %d after %d", b, c.Interrupt, a)
	if c.Interrupt < b || c.Interrupt > a {
		t.Fatalf("creation %d outside [%d, %d]", c.Interrupt, b, a)
	}
	if !c.AfterConnection(before) || c.AfterConnection(after) {
		t.Fatal("order against the connection is wrong")
	}
	self, err := Of(windows.CurrentProcess())
	if err != nil || self.Interrupt == 0 || !c.After(self) || self.After(c) {
		t.Fatalf("order against this process: %v %+v", err, self)
	}
}
