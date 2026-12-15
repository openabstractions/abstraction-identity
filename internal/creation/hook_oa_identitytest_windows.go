//go:build oa_identitytest

package creation

// SetHookForTest makes Of pass every reading through f until restore runs.
func SetHookForTest(f func(pid uint32, t Time) Time) (restore func()) {
	old := hook
	hook = f
	return func() { hook = old }
}
