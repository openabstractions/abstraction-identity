//go:build windows

package identity

import "testing"

// A machine policy that turns Developer Mode off decides over the Settings
// value it locks; with no policy, the Settings value decides.
func TestDeveloperMachinePolicyDecides(t *testing.T) {
	saved := machineValue
	t.Cleanup(func() { machineValue = saved })
	for _, c := range []struct {
		policy, unlock int // -1 is absent
		want           bool
	}{
		{-1, 1, true},
		{-1, 0, false},
		{-1, -1, false},
		{0, 1, false},
		{1, -1, true},
	} {
		machineValue = func(key, name string) (uint64, bool) {
			v := c.unlock
			if key == developerPolicyKey {
				v = c.policy
			}
			return uint64(max(v, 0)), v >= 0 && name == developerValue
		}
		if got := DeveloperMachine(); got != c.want {
			t.Errorf("policy %d, Settings %d: %v, want %v", c.policy, c.unlock, got, c.want)
		}
	}
}
