package identity

import (
	"net"
	"os"
)

type fileRunner interface {
	runsFile(*os.File) error
}

// RunsFile reports whether the bound process is still the process that was
// bound and runs file. Nil means it is alive and its executable is that
// file. A reaped process gives [ErrPeerGone], and a process that runs any
// other file gives [ErrNotProven]. It conveys no rights. A Linux
// [BindStartedProcess] binding compares the executable file; a macOS one
// compares the running code's code directory hash with the held signed
// file's. Others give [ErrUnimplemented].
func (b *Binding) RunsFile(file *os.File) error {
	if b == nil || b.inner == nil {
		return ErrNoBinding
	}
	r, ok := b.inner.(fileRunner)
	if !ok {
		return ErrUnimplemented
	}
	return r.runsFile(file)
}

func (b *bindingState) runsFile(file *os.File) error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return net.ErrClosed
	}
	r, ok := b.inner.(fileRunner)
	if !ok {
		return ErrUnimplemented
	}
	return r.runsFile(file)
}

func (b sharedBinder) runsFile(file *os.File) error {
	r, ok := b.binder.(fileRunner)
	if !ok {
		return ErrUnimplemented
	}
	return r.runsFile(file)
}
