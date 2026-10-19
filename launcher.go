package identity

import "errors"

// ErrNoLauncher means the process that started a peer's process cannot be
// proven: the platform keeps no record of it, the record names a process
// created after the peer's, or that process has exited.
var ErrNoLauncher = errors.New("identity: the peer's launcher cannot be proven")

// Launcher is the least a service asks of a peer's launcher before acting on
// it. Every fact is read through a pinned handle to a process found in this
// process's own snapshot, so none is the kernel's statement about a
// connection.
var Launcher = Need{
	User:    ProofBound,
	Process: ProofBound,
	Path:    ProofBound,
}

// LauncherOf describes the process that started peer's process [ID-S2]. It
// reads the operating system's record of the peer's parent through this
// process's own process snapshot, pins that process by a handle, and refuses
// with ErrNoLauncher a parent created after the peer's process (its id was
// reused) or one that has exited. The description carries the parent's user,
// process, path, package and code as a peer's would, at the proofs Launcher
// names. peer's process must be pinned by the caller's binding for the call.
// Platforms without a parent record return ErrUnimplemented.
func LauncherOf(peer *Peer, opts *Options) (*Peer, error) {
	if peer == nil {
		return nil, ErrNoPeer
	}
	child, err := peer.Process.AtLeast(ProofBound)
	if err != nil || child.Recycled || child.PID <= 0 || child.StartTime.IsZero() {
		return nil, ErrNoLauncher
	}
	return launcherOf(child, opts)
}
