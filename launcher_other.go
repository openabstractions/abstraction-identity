//go:build !windows

package identity

// launcherOf has no parent record to read here yet.
func launcherOf(Process, *Options) (*Peer, error) { return nil, ErrUnimplemented }
