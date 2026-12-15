package identity

// ProcessInstanceRunning reports whether the process instance p names still
// exists: its id now names a process with the same creation time. A process
// that cannot be read counts as ended.
func ProcessInstanceRunning(p Process) bool {
	if p.PID <= 0 || p.StartTime.IsZero() {
		return false
	}
	observed, err := processInstance(p.PID)
	return err == nil && SameProcessInstance(observed, p) == nil
}
