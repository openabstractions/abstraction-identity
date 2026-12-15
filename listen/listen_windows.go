package listen

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/internal/integrity"
	"golang.org/x/sys/windows"
)

var (
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	createNamedPipe  = kernel32.NewProc("CreateNamedPipeW")
	connectNamedPipe = kernel32.NewProc("ConnectNamedPipe")
	cancelIoEx       = kernel32.NewProc("CancelIoEx")
	waitNamedPipe    = kernel32.NewProc("WaitNamedPipeW")
)

const (
	errPipeConnected   = syscall.Errno(535)
	errPipeBusy        = syscall.Errno(231)
	busyWait           = 5000
	pipeAccessDuplex   = 3
	fileFlagOverlapped = 0x40000000
	fileFlagFirstPipe  = 0x00080000
	pipeRejectRemote   = 8
	// pipeWriteDAC lets this server rewrite its own pipe's door when the
	// admission widens (Admission.Admit). It is the server handle's right,
	// never a client's.
	pipeWriteDAC       = windows.WRITE_DAC
	unlimitedInstances = 255
	integrityMedium    = 0x2000
)

var errConnect = errors.New("listen: pipe connection failed")

type pipeConn struct {
	*os.File
	h  syscall.Handle
	at time.Time
}

// adoptPipeFile consumes one owned overlapped handle. Go deliberately skips
// overlapped-mode detection for cached syscall.Stdin; after stdin closes, a
// new pipe can reuse that number. Duplicate only that alias before NewFile.
func adoptPipeFile(h syscall.Handle, name string) (*os.File, syscall.Handle, error) {
	if h == syscall.Stdin {
		var duplicate windows.Handle
		self := windows.CurrentProcess()
		if err := windows.DuplicateHandle(self, windows.Handle(h), self, &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, 0, errors.Join(fmt.Errorf("listen: duplicate overlapped stdin-number pipe: %w", err), windows.CloseHandle(windows.Handle(h)))
		}
		if err := windows.CloseHandle(windows.Handle(h)); err != nil {
			return nil, 0, errors.Join(fmt.Errorf("listen: retire original pipe handle: %w", err), windows.CloseHandle(duplicate))
		}
		h = syscall.Handle(duplicate)
	}
	return os.NewFile(uintptr(h), name), h, nil
}

func (c *pipeConn) Bind() (*identity.Binding, error) {
	return identity.Bind(identity.Handle(c.h), &identity.Options{ConnectedAt: c.at})
}

type pipeListener struct {
	acceptMu  sync.Mutex
	accepting bool
	name      *uint16
	sa        *windows.SecurityAttributes
	mu        sync.Mutex
	waiting   syscall.Handle
	closed    bool
}

// Listen opens the pipe name with this account's door and each AppContainer
// its admission names (OpenAdmission), and keeps the door up to date as the
// admission widens while the listener runs.
func Listen(name string) (Listener, error) {
	used := admittedContainers(name)
	l, err := ListenAdmitting(name, used...)
	if err != nil {
		return nil, err
	}
	p := l.(*pipeListener)
	if err := attachAdmission(name, p, used); err != nil {
		return nil, errors.Join(err, p.Close())
	}
	return p, nil
}

// ListenAdmitting is Listen whose pipe also admits each AppContainer named in
// containers, by the string form of its SID: one entry per container beside
// this account's, with the medium label kept (ID-K1). The caller names the
// containers it created; a connecting process never names one. A SID that is
// not one AppContainer's, the all-application-packages groups included, is
// refused before the pipe exists.
func ListenAdmitting(name string, containers ...string) (Listener, error) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	for _, c := range containers {
		if err := appContainerSID(c); err != nil {
			return nil, err
		}
	}
	sa, err := ownAccountOnly(containers...)
	if err != nil {
		return nil, err
	}
	l := &pipeListener{name: n, sa: sa}
	if l.waiting, err = l.instance(fileFlagFirstPipe); errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
		return nil, fmt.Errorf("%w: another listener holds it, or a client of the last one has not "+
			"hung up: %s", ErrTaken, name)
	} else if err != nil {
		return nil, err
	}
	return l, nil
}

// A pipe created with no descriptor of its own does not get a closed door. The
// pipe filesystem supplies one that grants Everyone and ANONYMOUS LOGON read,
// and no integrity label, so a sandboxed process in this account reads it too.
// Both were measured, and both are attacked in listen_attack_windows_test.go.
func ownAccountOnly(containers ...string) (*windows.SecurityAttributes, error) {
	tok := windows.Token(windows.GetCurrentProcessToken())
	u, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("listen: whose account this is could not be read: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(pipeDescriptor(u.User.Sid.String(), ourLabel(tok), containers))
	if err != nil {
		return nil, fmt.Errorf("listen: the pipe's door could not be built: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

// pipeDescriptor is the pipe's door: this account, then one entry for each
// admitted AppContainer, protected, with the integrity label kept. One
// explicit entry lets a contained client through a medium label; granting
// ALL APPLICATION PACKAGES instead would admit every browser sandbox and
// Store app of the account (research/engine-sandbox/REPORT.md).
func pipeDescriptor(user, label string, containers []string) string {
	d := "D:P(A;;FA;;;" + user + ")"
	for _, c := range containers {
		// FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. Grant only
		// client data read/write and sync, so a client cannot become a server.
		d += "(A;;0x0012019B;;;" + c + ")"
	}
	return d + "S:(ML;;NRNWNX;;;" + label + ")"
}

// appContainerSID refuses s unless it is one AppContainer's SID:
// S-1-15-2 and seven sub-authorities.
func appContainerSID(s string) error {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return fmt.Errorf("listen: %q is no SID: %w", s, err)
	}
	// Judged on the canonical text: the SID lives outside Go's heap, where
	// x/sys's accessors trip the race detector's pointer checks.
	parts := strings.Split(sid.String(), "-")
	if len(parts) != 11 || parts[2] != "15" || parts[3] != "2" {
		return fmt.Errorf("listen: %s is not one AppContainer's SID", s)
	}
	return nil
}

// Medium is the integrity of the ordinary interactive process every client of
// this layer is, and it is the level below which a process can no longer write
// to the account's own profile - so below it a process is in the account
// without being able to act for it. Nothing may label an object above itself,
// and that refusal would arrive as the ACCESS_DENIED Listen reports as a taken
// name, so a service running lower than medium labels at its own level instead
// of failing with the wrong sentence.
func ourLabel(tok windows.Token) string {
	if rid, ok := integrity.RID(tok); ok && rid < integrityMedium {
		return "LW"
	}
	return "ME"
}

// The first instance claims the name, so nothing is already listening on it.
// It does not stop something starting beside it afterwards: the flag is a
// promise to whoever passes it, and an attacker omitting it is answered by the
// descriptor instead, which admits one account and nothing else.
// TestWhoCanStillTakeTheName is where that boundary is measured.
func (l *pipeListener) instance(claim uintptr) (syscall.Handle, error) {
	h, _, err := createNamedPipe.Call(uintptr(unsafe.Pointer(l.name)), pipeAccessDuplex|fileFlagOverlapped|pipeWriteDAC|claim, pipeRejectRemote,
		unlimitedInstances, 4096, 4096, 0, uintptr(unsafe.Pointer(l.sa)))
	if syscall.Handle(h) == syscall.InvalidHandle {
		return 0, err
	}
	return syscall.Handle(h), nil
}

func (l *pipeListener) Accept() (Conn, error) {
	for {
		a, err := l.arm()
		if err != nil {
			return nil, err
		}
		conn, err := l.connected(a)
		// ConnectNamedPipe reports ERROR_NO_DATA when the client closed
		// before connecting. connected retired that instance and prepared
		// its successor. Only that documented connect outcome is retried;
		// other OS failures and Close keep their original causes.
		if errors.Is(err, errConnect) && errors.Is(err, windows.ERROR_NO_DATA) {
			continue
		}
		return conn, err
	}
}

// armedAccept is one initiated connect. arm and connected are Accept's two
// halves; they are separate so a test can run them on different OS threads.
//
// The connect is issued on whichever OS thread runs arm. On a handle without a
// completion port Windows queues the request to that thread, and CancelIoEx
// does not return while that thread is blocked in unrelated synchronous I/O,
// such as a Go stdin reader the scheduler placed there. Each connect runs
// through its own completion port, which makes the request independent of the
// issuing thread.
type armedAccept struct {
	h       syscall.Handle
	port    windows.Handle
	o       windows.Overlapped
	cerr    error
	pending bool
}

// fileCompletionInformation is FILE_COMPLETION_INFORMATION. A zero port
// removes a handle's completion port association.
type fileCompletionInformation struct {
	Port windows.Handle
	Key  uintptr
}

// arm returns holding acceptMu, and holding mu unless the connect is pending.
func (l *pipeListener) arm() (*armedAccept, error) {
	// One pending instance has one accept owner, including while Close cancels it.
	l.acceptMu.Lock()
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		l.acceptMu.Unlock()
		return nil, net.ErrClosed
	}
	port, err := windows.CreateIoCompletionPort(windows.Handle(l.waiting), 0, 0, 1)
	if err != nil {
		l.mu.Unlock()
		l.acceptMu.Unlock()
		return nil, err
	}
	a := &armedAccept{h: l.waiting, port: port}
	// Initiate while ownership is locked: Close cannot retire h before this call.
	r, _, cerr := connectNamedPipe.Call(uintptr(a.h), uintptr(unsafe.Pointer(&a.o)))
	if r != 0 || errors.Is(cerr, errPipeConnected) {
		cerr = nil
	} else if errors.Is(cerr, syscall.ERROR_IO_PENDING) {
		a.pending = true
		l.accepting = true
		l.mu.Unlock()
	}
	a.cerr = cerr
	return a, nil
}

func (l *pipeListener) connected(a *armedAccept) (Conn, error) {
	defer l.acceptMu.Unlock()
	defer windows.CloseHandle(a.port)
	h, cerr := a.h, a.cerr
	if a.pending {
		var n uint32
		var key uintptr
		var o *windows.Overlapped
		// This port carries one handle and one pending request: this connect.
		cerr = windows.GetQueuedCompletionStatus(a.port, &n, &key, &o, windows.INFINITE)
		// The kernel held &a.o until this completion and wrote its status there.
		// Nothing below reads a, so without this the collector may free and reuse
		// that memory while the connect is pending, and the completion then
		// overwrites another object.
		runtime.KeepAlive(a)
		l.mu.Lock()
		l.accepting = false
	}
	defer l.mu.Unlock()
	at := time.Now()
	if l.closed {
		// Close cancelled pending I/O, but its handle stays alive until completion.
		syscall.CloseHandle(h)
		return nil, net.ErrClosed
	}
	next, err := l.instance(0)
	if err != nil {
		l.closed = true
		l.waiting = 0
		syscall.CloseHandle(h)
		return nil, err
	}
	l.waiting = next
	if cerr != nil {
		syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: %w", errConnect, cerr)
	}
	// os.NewFile joins the handle to the runtime poller, and a handle belongs to
	// one completion port at a time. Nothing is pending on it now.
	var info fileCompletionInformation
	if err := windows.NtSetInformationFile(windows.Handle(h), &windows.IO_STATUS_BLOCK{},
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), windows.FileReplaceCompletionInformation); err != nil {
		//unchecked: best-effort cleanup on an error path that already returns the NtSetInformationFile failure
		syscall.CloseHandle(h)
		return nil, fmt.Errorf("listen: the connected pipe could not leave its accept port: %w", err)
	}
	file, adopted, err := adoptPipeFile(h, "pipe")
	if err != nil {
		return nil, err
	}
	return channelIO(&pipeConn{File: file, h: adopted, at: at}), nil
}

// readmit rewrites the pipe's door to admit containers beside this account.
// A pipe's security descriptor belongs to its name and every instance shares
// it: writing it through the waiting instance changes the door every later
// open meets, and the next instance is created with the same door.
func (l *pipeListener) readmit(containers []string) error {
	for _, c := range containers {
		if err := appContainerSID(c); err != nil {
			return err
		}
	}
	sa, err := ownAccountOnly(containers...)
	if err != nil {
		return err
	}
	dacl, _, err := sa.SecurityDescriptor.DACL()
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.waiting == 0 {
		return nil
	}
	if err := windows.SetSecurityInfo(windows.Handle(l.waiting), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("listen: the pipe's door could not be rewritten: %w", err)
	}
	l.sa = sa
	return nil
}

func (l *pipeListener) Close() error {
	detachAdmission(l)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	l.closed = true
	h := l.waiting
	l.waiting = 0
	if l.accepting {
		// Accept owns this handle until its completion port drains cancellation.
		cancelIoEx.Call(uintptr(h), 0)
		return nil
	}
	return syscall.CloseHandle(h)
}

// identifyOnly is the authority this side hands the server it reaches.
// CreateFile with no quality of service defaults a named-pipe client to
// SecurityImpersonation, so the server may act as this process - open its
// files, reach the network as it - from the instant the handle opens, before
// this side has learned anything about who answered. Ordering is the whole
// problem: a client cannot verify first and grant afterwards.
// SECURITY_IDENTIFICATION is what a server needs to read this caller's
// identity and one level below what lets it wear that identity, and reading
// identity is all this layer's servers do.
const identifyOnly = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION

func Dial(name string) (net.Conn, error) { return dialPipeContext(context.Background(), name, true) }

// The three deadline methods are the embedded file's own, and they are left
// there deliberately: a handle opened overlapped joins the runtime's poller,
// so a deadline expires the read the way every other net.Conn does, and a
// handle that could not join says "file type does not support deadline"
// instead of returning nil to a caller who then waits forever.
type fileConn struct{ *os.File }

func (c fileConn) LocalAddr() net.Addr  { return pipeAddr(c.Name()) }
func (c fileConn) RemoteAddr() net.Addr { return pipeAddr(c.Name()) }

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

// Endpoint expands a local service name and preserves an already-qualified
// pipe address. Older provider entrypoints call Endpoint on the substituted
// supervisor argument; preserving that address avoids a second pipe prefix.
func Endpoint(service string) string {
	const pipePrefix = `\\.\pipe\`
	if len(service) > len(pipePrefix) && strings.EqualFold(service[:len(pipePrefix)], pipePrefix) {
		return service
	}
	return pipePrefix + "openabstractions-" + service
}

func (*pipeListener) localParkedListener() {}
