//go:build windows

package identity

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/creation"
)

// The Windows loopback binding reads the TCP owner table.
//
// Windows records, for each TCP connection, the process id that created the
// socket, and GetExtendedTcpTable returns it beside the four-tuple. The number
// is not stamped onto the connection the way a pipe's client process id is; it
// is the table's record of the creator, and a handle to the socket can be
// duplicated into another process that then does the talking while the table
// still names the creator. So the binding pins the creator with a process
// handle, as bind_windows.go does for pipes, and treats one observation as a
// contradiction: the creator has exited while the client end is still
// established. A socket outlives the process that created it only when another
// process holds it, and that process is not the one the table names.
//
// A creator that is alive and has handed a duplicate to a second process is not
// visible here, the same limit the pipe binding documents: the answer is the
// process that opened the connection.
//
// A half-closed connection still carries data one way. When the client end has
// sent its FIN (FIN_WAIT_1, FIN_WAIT_2) it can still read a reply, and when it
// has received the server's FIN (CLOSE_WAIT) it can still send. Windows keeps
// such a row, under the creator's pid, both when the creator closed the socket
// and exited and when a second process holds it and half-closed it; the table
// cannot tell the two apart. A recheck therefore refuses a half-closed
// connection whose creator has exited, as ErrPeerGone: the honest reading is a
// client that closed and left, and no reply goes out under its identity to a
// process the table cannot name.

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	tcpTableOwnerPIDConnections = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS
	mibTCPStateEstablished      = 5 // MIB_TCP_STATE_ESTAB
	mibTCPStateFinWait1         = 6 // MIB_TCP_STATE_FIN_WAIT1
	mibTCPStateFinWait2         = 7 // MIB_TCP_STATE_FIN_WAIT2
	mibTCPStateCloseWait        = 8 // MIB_TCP_STATE_CLOSE_WAIT
	errorInsufficientBuffer     = 122
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type tcpOwner struct {
	pid   uint32
	state uint32
}

func (o tcpOwner) established() bool { return o.state == mibTCPStateEstablished }

// halfClosed names a client-end state in which one direction still carries
// data, or "" for any other state.
func (o tcpOwner) halfClosed() string {
	switch o.state {
	case mibTCPStateFinWait1:
		return "FIN_WAIT_1"
	case mibTCPStateFinWait2:
		return "FIN_WAIT_2"
	case mibTCPStateCloseWait:
		return "CLOSE_WAIT"
	}
	return ""
}

// mibTCP6RowOwnerPID is MIB_TCP6ROW_OWNER_PID: the IPv6 row, whose scope ids
// are zero on loopback.
type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

func (r *mibTCP6RowOwnerPID) local() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(r.LocalAddr), tablePort(r.LocalPort))
}

func (r *mibTCP6RowOwnerPID) remote() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(r.RemoteAddr), tablePort(r.RemotePort))
}

func (r *mibTCPRowOwnerPID) local() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&r.LocalAddr))), tablePort(r.LocalPort))
}

func (r *mibTCPRowOwnerPID) remote() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&r.RemoteAddr))), tablePort(r.RemotePort))
}

// tablePort converts a port the table stores in network byte order in the low
// 16 bits of a DWORD.
func tablePort(p uint32) uint16 { return uint16(p&0xff)<<8 | uint16(p>>8&0xff) }

// ownerOf finds the row whose local end is client and remote end is server,
// in the IPv4 table for an IPv4 connection and the IPv6 table for one on
// ::1. A missing row returns ok false.
func ownerOf(client, server netip.AddrPort) (tcpOwner, bool, error) {
	family, rowSize := uint32(windows.AF_INET), unsafe.Sizeof(mibTCPRowOwnerPID{})
	if client.Addr().Is6() {
		family, rowSize = windows.AF_INET6, unsafe.Sizeof(mibTCP6RowOwnerPID{})
	}
	size := uint32(64 * 1024)
	for attempt := 0; attempt < 8; attempt++ {
		buf := make([]byte, size)
		//unchecked: Call's error is the raw GetLastError, not meaningful without a failed primary return, which is checked below
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPIDConnections, 0)
		if r == errorInsufficientBuffer {
			size += 16 * 1024
			continue
		}
		if r != 0 {
			return tcpOwner{}, false, fmt.Errorf("GetExtendedTcpTable: %w", windows.Errno(r))
		}
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		if uintptr(n)*rowSize+4 > uintptr(len(buf)) {
			return tcpOwner{}, false, errors.New("GetExtendedTcpTable: table larger than its buffer")
		}
		for i := uintptr(0); i < uintptr(n); i++ {
			at := unsafe.Pointer(&buf[4+i*rowSize])
			if family == windows.AF_INET6 {
				row := (*mibTCP6RowOwnerPID)(at)
				if row.local() == client && row.remote() == server {
					return tcpOwner{pid: row.OwningPID, state: row.State}, true, nil
				}
				continue
			}
			row := (*mibTCPRowOwnerPID)(at)
			if row.local() == client && row.remote() == server {
				return tcpOwner{pid: row.OwningPID, state: row.State}, true, nil
			}
		}
		return tcpOwner{}, false, nil
	}
	return tcpOwner{}, false, errors.New("GetExtendedTcpTable: the table kept growing")
}

func loopbackCeiling() Limits {
	return Limits{
		Platform:  "windows",
		Transport: TransportLoopback,
		Bindable:  true,
		Binding:   "the TCP owner table: GetExtendedTcpTable names the process that created the client socket, an open process handle whose creation time predates the connection pins it, a creator that has exited while the connection is still established is refused as moved, and one that has exited while the connection is half-closed is refused as gone",
		Stronger:  "npipe: the kernel names the pipe's client process on the pipe instance itself, and the user comes from the client's own impersonation token at kernel",
		Best: Need{
			User:    ProofBound,
			Process: ProofBound,
			Path:    ProofBound,
			Package: ProofSigned,
			Code:    ProofBound,
		},
		Why: map[string]string{
			"user":    "read from the access token of the pinned creator process; the connection carries no token of its own",
			"process": "the TCP owner table's record of the process that created the client socket, pinned by a process handle whose creation time predates the connection",
			"path":    "the image path is read through the pinned process handle; a path is a name, not an identity",
			"package": "an MSIX package full name read through the pinned process handle",
			"code":    "Authenticode verifies a file, and Windows exposes no way to verify the image a running process executes",
		},
	}
}

type loopbackWindowsBinding struct {
	client, server netip.AddrPort
	proc           windows.Handle
	pid            uint32
	started        time.Time
	// table reads the owner table on recheck; nil reads it through ownerOf.
	// Tests set it to inject a failed read.
	table func(client, server netip.AddrPort) (tcpOwner, bool, error)
}

func (b *loopbackWindowsBinding) ownerRow() (tcpOwner, bool, error) {
	if b.table != nil {
		return b.table(b.client, b.server)
	}
	return ownerOf(b.client, b.server)
}

func bindLoopback(client, server netip.AddrPort, opts *Options) (binder, *Peer, error) {
	owner, found, err := ownerOf(client, server)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrNoBinding, err)
	}
	if !found {
		return nil, nil, fmt.Errorf("%w: the TCP owner table has no row for %s -> %s", ErrPeerGone, client, server)
	}
	if owner.pid == 0 {
		return nil, nil, fmt.Errorf("%w: the TCP owner table names no process for %s", ErrNoBinding, client)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, owner.pid)
	if err != nil {
		if owner.established() {
			return nil, nil, fmt.Errorf("%w: pid %d created the client socket and can no longer be opened (%v), while the connection is still established; another process holds it", ErrPeerMoved, owner.pid, err)
		}
		return nil, nil, fmt.Errorf("%w: pid %d could not be opened (%v)", ErrPeerGone, owner.pid, err)
	}
	b := &loopbackWindowsBinding{client: client, server: server, proc: proc, pid: owner.pid}
	created, err := creation.Of(proc)
	b.started = created.Wall
	if err != nil {
		//unchecked: best-effort handle release on an error path that already returns the processStartTime failure
		b.release()
		return nil, nil, fmt.Errorf("%w: the creator's start time could not be read: %v", ErrNoBinding, err)
	}
	if connectedAt := opts.connectedAt(); created.AfterConnection(connectedAt) {
		//unchecked: best-effort handle release on an error path that already returns the start-time mismatch
		b.release()
		return nil, nil, fmt.Errorf("%w: pid %d belongs to a process created at %s, after this connection existed at %s",
			ErrPeerMoved, owner.pid, b.started.Format(time.RFC3339Nano), connectedAt.Format(time.RFC3339Nano))
	}
	// The table is read again with the process pinned, so the pid the row names
	// cannot have been reassigned between the two reads.
	if err := b.recheck(); err != nil {
		//unchecked: best-effort handle release on an error path that already returns the recheck failure
		b.release()
		return nil, nil, err
	}
	peer, err := b.peer(opts)
	if err != nil {
		//unchecked: best-effort handle release on an error path that already returns the peer lookup failure
		b.release()
		return nil, nil, err
	}
	return b, peer, nil
}

func (b *loopbackWindowsBinding) peer(opts *Options) (*Peer, error) {
	return pinnedProcessPeer(b.proc, b.pid, b.started, TransportLoopback,
		"read from the access token of the process that created the client socket, through a handle that cannot be a recycled pid",
		"the TCP owner table names the process that created the client socket; its handle is pinned and its creation time predates the connection",
		"transport: a loopback TCP connection carries no credentials; the process came from the TCP owner table", opts)
}

// processUser reads the principal off a pinned process's primary token.
func processUser(proc windows.Handle) (User, string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return User{}, "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return User{}, "", err
	}
	sid, err := u.User.Sid.Copy()
	if err != nil {
		return User{}, "", err
	}
	label := readTokenLabel(tok)
	user := User{Kind: "windows", SID: sid.String(), Elevated: readTokenElevated(tok, label), Integrity: label.integrity, IntegrityRID: label.rid,
		Restricted: label.restricted, UID: -1, GID: -1}
	why := label.why
	if name, domain, err := accountName(sid); err == nil {
		user.Name, user.Domain = name, domain
	} else {
		why = joinWhy(why, "the SID has no resolvable account name ("+err.Error()+")")
	}
	user, why = withContainer(user, label, why)
	return user, why, nil
}

func (b *loopbackWindowsBinding) recheck() error {
	// Liveness is read before the table. A process's handles, its sockets
	// among them, are closed before its process object signals exit, so a
	// creator seen exited here has already closed its own end, and a row the
	// table then shows established or half-closed is held by another process
	// or left by a client that closed and exited. Read the other way round, a
	// client that closes and exits between the two reads would look moved.
	alive, err := b.alive()
	if err != nil {
		return fmt.Errorf("%w: whether pid %d still runs could not be read to recheck %s: %v", ErrNoBinding, b.pid, b.client, err)
	}
	// An unreadable table proves nothing about the peer and is refused. A
	// missing row is the connection having closed, which contradicts nothing
	// about who opened it.
	owner, found, err := b.ownerRow()
	if err != nil {
		return fmt.Errorf("%w: the TCP owner table could not be read to recheck %s: %v", ErrNoBinding, b.client, err)
	}
	if !found {
		return nil
	}
	// A row in a state that carries no data either way (CLOSING, LAST_ACK,
	// TIME_WAIT) is a finished connection, and Windows lists TIME_WAIT rows
	// under pid 0.
	if !owner.established() && owner.halfClosed() == "" {
		return nil
	}
	if owner.pid != b.pid {
		return fmt.Errorf("%w: the TCP owner table now names pid %d for %s; it named pid %d when the connection was accepted", ErrPeerMoved, owner.pid, b.client, b.pid)
	}
	started, err := processStartTime(b.proc)
	if err != nil {
		return fmt.Errorf("%w: the creation time of pid %d could not be read to recheck %s: %v", ErrNoBinding, b.pid, b.client, err)
	}
	if !started.Equal(b.started) {
		return fmt.Errorf("%w: pid %d was created at %s and is now reported as created at %s", ErrPeerMoved, b.pid, b.started.Format(time.RFC3339Nano), started.Format(time.RFC3339Nano))
	}
	if alive {
		return nil
	}
	if owner.established() {
		return fmt.Errorf("%w: pid %d created the client socket and has exited, and the connection is still established; another process holds the socket", ErrPeerMoved, b.pid)
	}
	if state := owner.halfClosed(); state != "" {
		return fmt.Errorf("%w: pid %d created the client socket and has exited, and the connection is half-closed (%s); the owner table cannot tell a client that closed and exited from another process holding the socket, so nothing is answered for pid %d", ErrPeerGone, b.pid, state, b.pid)
	}
	return nil
}

func (b *loopbackWindowsBinding) alive() (bool, error) {
	return windowsProcessAlive(b.proc)
}

func (b *loopbackWindowsBinding) release() error {
	if b.proc == 0 {
		return nil
	}
	err := windows.CloseHandle(b.proc)
	b.proc = 0
	return err
}
