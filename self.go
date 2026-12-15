package identity

import (
	"errors"
	"os"
)

// Self returns the principal the operating system attributes to the calling
// process [ID-S1]: on Windows the primary token's user SID, elevation and
// mandatory integrity level, on Linux and macOS the effective uid and gid.
// Native macOS builds also return the current task's kernel audit-session ID;
// failure to read it returns an error. Other builds leave that ID unknown.
// It reads this process's own token or credentials and never a peer. A
// service compares a peer's kernel-proven User with it to decide whether the
// peer holds at least the service's own authority.
func Self() (User, error) { return self() }

// SelfProcess returns the calling process as a peer's Process names it: its
// id and its creation time, read the way a binding reads a peer's, and on
// macOS its pidversion from its own task's audit token [ID-M8]. A service
// compares a peer's Process with it (SameProcessInstance) to recognize its
// own process across a connection; a reused process id carries another
// creation time and pidversion.
func SelfProcess() (Process, error) {
	started, err := selfStartTime()
	if err != nil {
		return Process{}, err
	}
	generation, err := processGeneration(os.Getpid())
	if err != nil && !errors.Is(err, errNoGeneration) {
		return Process{}, err
	}
	return Process{PID: os.Getpid(), StartTime: started, Generation: generation}, nil
}

// ProcessInstance names a process this program started, by its handle, as a
// peer's Process names it: its id and its creation time, read from the OS,
// and on macOS its pidversion through a task name right [ID-M8]. When that
// right is refused, Generation stays zero and the value cannot pin a server
// over XPC. The caller holds the handle and has not waited on it, so the id
// names that child.
func ProcessInstance(child *os.Process) (Process, error) {
	if child == nil {
		return Process{}, errors.New("identity: no process to name")
	}
	return processInstance(child.Pid)
}

// processInstance reads the process's ID, creation time and, on macOS,
// pidversion from the OS.
func processInstance(pid int) (Process, error) {
	started, err := startTimeOf(pid)
	if err != nil {
		return Process{}, err
	}
	generation, _ := processGeneration(pid)
	return Process{PID: pid, StartTime: started, Generation: generation}, nil
}

// CreatedAfter reports whether process a was created after process b, as
// Process values from this package name them. The order is read on a clock
// that does not jump where the platform keeps one for each process: on
// Windows the interrupt time of each creation, while both processes can be
// opened and are the ones their StartTime names. Otherwise StartTime
// decides.
func CreatedAfter(a, b Process) bool { return createdAfter(a, b) }

// ParentProcess returns the process that started the calling one, as a
// peer's Process names it: its id and its creation time, and on macOS its
// pidversion. A process that later reuses the id carries another creation
// time and pidversion. A parent that cannot
// be read, or an id that already names a process started after the caller,
// is an error.
func ParentProcess() (Process, error) {
	self, err := SelfProcess()
	if err != nil {
		return Process{}, err
	}
	parent, err := processInstance(os.Getppid())
	if err != nil {
		return Process{}, err
	}
	if createdAfter(parent, self) {
		return Process{}, errors.New("identity: the parent's process id names a later process")
	}
	// A child whose parent exits is reparented, so an unchanged parent id
	// shows the parent held it across both reads above, and its creation time
	// and pidversion name the same process [ID-M8].
	if os.Getppid() != parent.PID {
		return Process{}, errors.New("identity: the parent exited while it was read")
	}
	return parent, nil
}
