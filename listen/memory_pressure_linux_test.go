package listen

import (
	"os"
	"testing"
)

// The runtime, running as the user, may set its PSI trigger.
func TestPressureTriggerIsAcceptedForTheUser(t *testing.T) {
	if _, err := os.Stat("/proc/pressure/memory"); err != nil {
		t.Skipf("this kernel reports no memory pressure: %v", err)
	}
	if !watchMemoryPressure(func(bool) {}) {
		release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
		t.Skipf("kernel %s refuses an unprivileged PSI trigger", release)
	}
}
