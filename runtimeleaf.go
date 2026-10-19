package identity

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// RuntimeLeafVariable names the listener the runtime handed a provider it
// started, as EndpointPrefix and the inherited handle or file descriptor
// (architect ruling 2026-11-28, engines off TCP, point H). The provider
// serves its designated runtime channel on that listener alone and admits a
// connection only when the kernel names its parent as the peer. A provider
// started without it, by a person or an older runtime, serves no designated
// runtime channel.
const RuntimeLeafVariable = "ABSTRACTION_RUNTIME_LEAF"

// EndpointPrefix begins an inherited endpoint's name, oa-endpoint:<N> with N
// the inherited listener's handle or file descriptor (architect ruling 47,
// choice 16), in oa-loan:<N>'s form.
const EndpointPrefix = "oa-endpoint:"

// LauncherVariable names a child's launcher in its environment on Windows:
// oa-launcher:<H>, H the inherited handle to the launcher's own process
// (ruling 2026-11-28, amendment "the contained engine's launcher").
const LauncherVariable = "ABSTRACTION_LAUNCHER"

// LauncherPrefix begins LauncherVariable's value, in EndpointPrefix's form.
const LauncherPrefix = "oa-launcher:"

// ErrNoRuntimeLeaf reports a process its starter handed no runtime leaf.
var ErrNoRuntimeLeaf = errors.New("identity: no runtime leaf was handed to this process")

// ErrRuntimeLeaf reports a runtime leaf this process cannot take: a
// malformed variable, a handle that is no AF_UNIX listener, a launcher
// handle that does not name this process's parent, or a leaf already taken.
var ErrRuntimeLeaf = errors.New("identity: the runtime leaf is refused")

// starting is the runtime that started this process, read once.
var starting struct {
	once   sync.Once
	parent *startingParent
	leaf   uintptr
	// listener is a test's leaf (UseTestRuntimeLeaf), taken in place of
	// the inherited handle.
	listener net.Listener
	err      error
	taken    bool
	mu       sync.Mutex
}

// startingParent is this process's parent as its runtime leaf names it,
// held so that its id stays unreused while this process runs.
type startingParent struct {
	process Process
	hold    parentHold
}

// readStarting reads and removes RuntimeLeafVariable and LauncherVariable,
// so no child of this process inherits either, and proves the parent.
func readStarting() {
	starting.once.Do(func() {
		value, present := os.LookupEnv(RuntimeLeafVariable)
		launcher, launcherPresent := os.LookupEnv(LauncherVariable)
		//unchecked: removing a variable from this process's own environment fails only for an invalid name
		os.Unsetenv(RuntimeLeafVariable)
		if launcherPresent {
			//unchecked: as above
			os.Unsetenv(LauncherVariable)
		}
		if !present {
			starting.err = ErrNoRuntimeLeaf
			return
		}
		leaf, err := parseInherited(value, EndpointPrefix)
		if err != nil {
			starting.err = fmt.Errorf("%w: %s: %v", ErrRuntimeLeaf, RuntimeLeafVariable, err)
			return
		}
		if err := forbidInheritance(value, launcher, launcherPresent); err != nil {
			closeInherited(leaf)
			starting.err = fmt.Errorf("%w: the handed handles stay inheritable: %v", ErrRuntimeLeaf, err)
			return
		}
		parent, err := proveParent(launcher, launcherPresent)
		if err != nil {
			closeInherited(leaf)
			starting.err = fmt.Errorf("%w: %v", ErrRuntimeLeaf, err)
			return
		}
		starting.parent, starting.leaf = parent, leaf
	})
}

// init makes a handed runtime leaf, and on Windows its launcher handle,
// non-inheritable as this process starts (identity ID-T10). A provider that
// never adopts its leaf then hands it to no program it starts. The
// variables stay for StartingRuntime and AdoptRuntimeLeaf. A process
// without a leaf, such as an engine its provider started with a launcher
// handle, is left as it is.
func init() {
	value, present := os.LookupEnv(RuntimeLeafVariable)
	if !present {
		return
	}
	launcher, launcherPresent := os.LookupEnv(LauncherVariable)
	//unchecked: readStarting repeats this and refuses the leaf when it fails
	forbidInheritance(value, launcher, launcherPresent)
}

// forbidInheritance makes the leaf value names non-inheritable: FD_CLOEXEC
// on Linux and macOS, HANDLE_FLAG_INHERIT cleared on Windows, where the
// launcher handle is cleared too. Go's exec keeps every descriptor without
// FD_CLOEXEC, and a grandchild holding the leaf would hold a listener the
// runtime admits.
func forbidInheritance(value, launcher string, launcherPresent bool) error {
	var errs []error
	if leaf, err := parseInherited(value, EndpointPrefix); err == nil {
		errs = append(errs, forbidInherit(leaf))
	}
	if launcherPresent && runtime.GOOS == "windows" {
		if h, err := parseInherited(launcher, LauncherPrefix); err == nil {
			errs = append(errs, forbidInherit(h))
		}
	}
	return errors.Join(errs...)
}

func parseInherited(value, prefix string) (uintptr, error) {
	digits, ok := strings.CutPrefix(value, prefix)
	if !ok {
		return 0, fmt.Errorf("%q does not begin with %s", value, prefix)
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || n == 0 || uint64(uintptr(n)) != n {
		return 0, fmt.Errorf("%q names no handle", value)
	}
	return uintptr(n), nil
}

// StartingRuntime is the runtime that started this process and handed it a
// runtime leaf: its parent, by process id and creation time. On Windows the
// parent is the process the inherited launcher handle names, which must be
// the parent the process snapshot records and older than this process; the
// handle is held for this process's lifetime. On Linux and macOS it is the
// parent process id read at the first call, and this process exits when
// that parent exits (PR_SET_PDEATHSIG; kqueue NOTE_EXIT). A process with no
// runtime leaf answers ErrNoRuntimeLeaf. The first call reads and removes
// the variables; call it, or AdoptRuntimeLeaf, before starting a child.
func StartingRuntime() (Process, error) {
	readStarting()
	starting.mu.Lock()
	defer starting.mu.Unlock()
	if starting.err != nil {
		return Process{}, starting.err
	}
	return starting.parent.process, nil
}

// A RuntimeLeaf is the listener the starting runtime handed this process,
// adopted: Accept returns only connections whose kernel peer id is the
// parent, bound to that parent.
type RuntimeLeaf struct {
	listener net.Listener
	parent   *startingParent
	// Refused, assigned before the first Accept, hears each refused
	// connection's reason. Nil drops them.
	Refused func(error)
}

// AdoptRuntimeLeaf takes the runtime leaf this process was handed. It
// succeeds once per process; ErrNoRuntimeLeaf reports a process started
// without one, which serves no designated runtime channel.
func AdoptRuntimeLeaf() (*RuntimeLeaf, error) {
	readStarting()
	starting.mu.Lock()
	defer starting.mu.Unlock()
	if starting.err != nil {
		return nil, starting.err
	}
	if starting.taken {
		return nil, fmt.Errorf("%w: the runtime leaf is already served", ErrRuntimeLeaf)
	}
	starting.taken = true
	l, err := starting.listener, error(nil)
	starting.listener = nil
	if l == nil {
		l, err = adoptListener(starting.leaf)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRuntimeLeaf, err)
	}
	if _, ok := l.(*net.UnixListener); !ok {
		//unchecked: the refusal is the error returned
		l.Close()
		return nil, fmt.Errorf("%w: the inherited handle is no AF_UNIX listener", ErrRuntimeLeaf)
	}
	return &RuntimeLeaf{listener: l, parent: starting.parent}, nil
}

// UseTestRuntimeLeaf makes l this test process's runtime leaf, with this
// process as the starting runtime it admits, for a test that serves a
// designated runtime channel in one process. The next AdoptRuntimeLeaf takes
// l. It refuses outside a test binary (testing.Testing).
func UseTestRuntimeLeaf(l net.Listener) error {
	if !testing.Testing() {
		return fmt.Errorf("%w: a test runtime leaf outside a test", ErrRuntimeLeaf)
	}
	self, err := SelfProcess()
	if err != nil {
		return err
	}
	hold, err := holdSelf()
	if err != nil {
		return err
	}
	readStarting()
	starting.mu.Lock()
	defer starting.mu.Unlock()
	starting.parent = &startingParent{process: self, hold: hold}
	starting.listener, starting.taken, starting.err = l, false, nil
	return nil
}

// Parent is the runtime the leaf admits.
func (l *RuntimeLeaf) Parent() Process { return l.parent.process }

// Accept waits for the next connection the parent makes and binds it. A
// connection from any other process is closed unanswered and reported to
// Refused.
func (l *RuntimeLeaf) Accept() (net.Conn, *Binding, error) {
	for {
		c, err := l.listener.Accept()
		if err != nil {
			return nil, nil, err
		}
		b, err := bindLeafConn(c, l.parent, &Options{ConnectedAt: time.Now()})
		if err == nil {
			return c, b, nil
		}
		//unchecked: the refused connection is closed unanswered; its reason is reported below
		c.Close()
		if l.Refused != nil {
			l.Refused(err)
		}
	}
}

// Close stops accepting.
func (l *RuntimeLeaf) Close() error { return l.listener.Close() }

// Addr is the leaf's address.
func (l *RuntimeLeaf) Addr() net.Addr { return l.listener.Addr() }

// leafAdmits refuses a peer process id that is not the parent's.
func leafAdmits(pid int, parent *startingParent) error {
	if pid <= 0 {
		return fmt.Errorf("%w: the kernel names no process for the runtime leaf's peer", ErrNoBinding)
	}
	if pid != parent.process.PID {
		return fmt.Errorf("%w: pid %d connected to it; only the starting runtime, pid %d, is admitted",
			ErrRuntimeLeaf, pid, parent.process.PID)
	}
	return nil
}
