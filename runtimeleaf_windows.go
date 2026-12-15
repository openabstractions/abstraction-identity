//go:build windows

package identity

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/creation"
)

// parentHold is the inherited handle to the starting runtime's process,
// held for this process's lifetime so that the parent's id is not reused.
type parentHold struct{ proc windows.Handle }

// proveParent reads the launcher handle and requires it to name this
// process's parent in the process snapshot, created before this process
// (ruling 2026-11-28, amendment "the contained engine's launcher", 3).
// The runtime's kill-on-close job, which forbids breakaway, ends this
// process when the runtime exits.
func proveParent(launcher string, present bool) (*startingParent, error) {
	if !present {
		return nil, fmt.Errorf("%s is absent", LauncherVariable)
	}
	h, err := parseInherited(launcher, LauncherPrefix)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", LauncherVariable, err)
	}
	proc := windows.Handle(h)
	fail := func(err error) (*startingParent, error) {
		//unchecked: the refusal is the error returned
		windows.CloseHandle(proc)
		return nil, err
	}
	self, err := SelfProcess()
	if err != nil {
		return fail(err)
	}
	ppid, err := snapshotParent(uint32(self.PID))
	if err != nil {
		return fail(err)
	}
	named, err := windows.GetProcessId(proc)
	if err != nil {
		return fail(fmt.Errorf("the launcher handle names no process: %v", err))
	}
	if named != ppid {
		return fail(fmt.Errorf("the launcher handle names pid %d; this process's parent is pid %d", named, ppid))
	}
	parentCreated, err := creation.Of(proc)
	started := parentCreated.Wall
	if err != nil {
		return fail(fmt.Errorf("the launcher's creation time: %v", err))
	}
	selfCreated, err := creation.Of(windows.CurrentProcess())
	if err != nil {
		return fail(fmt.Errorf("this process's creation time: %w", err))
	}
	if parentCreated.After(selfCreated) {
		return fail(fmt.Errorf("the launcher, pid %d, was created after this process", named))
	}
	return &startingParent{process: Process{PID: int(named), StartTime: started}, hold: parentHold{proc: proc}}, nil
}

func closeInherited(h uintptr) {
	//unchecked: a handle this process refuses to adopt is released; nothing else uses it
	windows.CloseHandle(windows.Handle(h))
}

// adoptListener takes the inherited AF_UNIX listener at handle h. The net
// package duplicates the socket for its poller; the inherited handle closes.
func adoptListener(h uintptr) (net.Listener, error) {
	f := os.NewFile(h, "runtime-leaf")
	l, err := net.FileListener(f)
	//unchecked: FileListener holds its own duplicate; the inherited handle is released either way
	f.Close()
	return l, err
}

// leafBinding pins the parent through the held launcher handle and asks
// the kernel again for the socket's peer before each recheck.
type leafBinding struct {
	socket windows.Handle
	parent *startingParent
}

func (b *leafBinding) recheck() error {
	pid, err := unixPeerPID(b.socket)
	if err != nil {
		if disconnected(err) {
			return nil
		}
		return fmt.Errorf("%w: SIO_AF_UNIX_GETPEERPID: %v", ErrNoBinding, err)
	}
	return leafAdmits(int(pid), b.parent)
}

func (b *leafBinding) alive() (bool, error) { return windowsProcessAlive(b.parent.hold.proc) }

// release keeps the launcher handle, which this process holds for life.
func (b *leafBinding) release() error { return nil }

// bindLeafConn admits c only when SIO_AF_UNIX_GETPEERPID names the parent,
// and reads the peer through the held launcher handle. The kernel named the
// process id and the handle pins it, so its user and process carry kernel
// proof.
func bindLeafConn(c net.Conn, parent *startingParent, opts *Options) (*Binding, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil, ErrUnsupportedConn
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, ErrUnsupportedConn
	}
	var b *leafBinding
	var ierr error
	if err := raw.Control(func(fd uintptr) {
		b = &leafBinding{socket: windows.Handle(fd), parent: parent}
		ierr = b.recheck()
	}); err != nil {
		return nil, ErrUnsupportedConn
	}
	if ierr != nil {
		return nil, ierr
	}
	if alive, err := b.alive(); err != nil || !alive {
		return nil, errors.Join(ErrPeerGone, err)
	}
	peer, err := pinnedProcessPeer(parent.hold.proc, uint32(parent.process.PID), parent.process.StartTime, string(TransportUnix),
		"read from the access token of the starting runtime, through the launcher handle it handed this process",
		"SIO_AF_UNIX_GETPEERPID names the starting runtime; the launcher handle pins it, created before this process",
		"transport: the runtime leaf, an AF_UNIX listener the starting runtime handed this process", opts)
	if err != nil {
		return nil, err
	}
	user, _ := peer.User.Get()
	peer.User = attr("user", user, ProofKernel, peer.User.Why())
	peer.Process = attr("process", parent.process, ProofKernel, peer.Process.Why())
	return &Binding{peer: peer, boundAt: time.Now(), inner: &bindingState{inner: b}}, nil
}

// holdSelf is a handle to this process, for a test's runtime leaf.
func holdSelf() (parentHold, error) {
	self := windows.CurrentProcess()
	var h windows.Handle
	if err := windows.DuplicateHandle(self, self, self, &h, windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, 0); err != nil {
		return parentHold{}, err
	}
	return parentHold{proc: h}, nil
}

// forbidInherit clears HANDLE_FLAG_INHERIT on h.
func forbidInherit(h uintptr) error {
	return windows.SetHandleInformation(windows.Handle(h), windows.HANDLE_FLAG_INHERIT, 0)
}
