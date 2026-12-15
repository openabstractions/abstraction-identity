package identity

// ProcessInstanceRunning reports whether the process instance p names still
// runs: its id names a process with the same creation time that has not
// ended. A process that cannot be read counts as ended.
func ProcessInstanceRunning(p Process) bool {
	if p.PID <= 0 || p.StartTime.IsZero() {
		return false
	}
	observed, err := processInstance(p.PID)
	return err == nil && SameProcessInstance(observed, p) == nil && !processEnded(p.PID)
}
