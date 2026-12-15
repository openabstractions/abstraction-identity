package identity

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

// TransportLoopback names a loopback TCP connection in Peer.Transport and
// Limits.Transport.
const TransportLoopback = "tcp-loopback"

// LoopbackNeed is the proof a loopback peer is admitted at: user, process
// and path bound to the process that opened the connection. The socket
// carries no kernel credentials, so no loopback peer reaches kernel proof.
var LoopbackNeed = Need{User: ProofBound, Process: ProofBound, Path: ProofBound}

// BindLoopback binds the process on the other end of an accepted loopback TCP
// connection, on 127.0.0.0/8 or ::1, through the operating system's
// socket-owner table.
//
// A loopback socket carries no peer credentials: the kernel stamps nothing onto
// the connection that names the process at the other end. What it does keep is
// a table of the sockets each process owns. The binding looks the client's end
// of this connection up in that table, pins the process it names, and refuses
// afterwards when the table stops agreeing:
//
//   - Windows: GetExtendedTcpTable with TCP_TABLE_OWNER_PID_CONNECTIONS, for
//     the connection's address family, names the process that created the
//     client socket. The binding opens that process, requires its creation
//     time to predate the connection, and refuses with [ErrPeerMoved] once
//     the process has exited while the connection is still established,
//     because another process then holds the socket. A connection that is
//     half-closed once the process has exited is refused with [ErrPeerGone]:
//     the table cannot tell a client that closed and left from another
//     process holding the socket.
//   - Linux: /proc/net/tcp, or /proc/net/tcp6 on ::1, names the socket inode
//     and its owning uid, and the binding finds the one same-uid process
//     whose descriptor table holds that inode, pins it with pidfd_open,
//     captures its image path and keeps its image in the process-instance
//     record, as for a Unix socket peer. A socket held by two processes, or later held
//     by a different one, is [ErrPeerMoved], established or half-closed.
//   - macOS: [ErrNoBinding]. The recorded identity refusal stands; see
//     [LoopbackCeiling].
//
// Call it on the line after accept, before the service reads a byte, and
// re-check with [Binding.Peer] before acting. A dialed connection names the
// listening service; callers proving an engine they dialed should use
// [BindLoopbackServer]. The returned Binding must be closed before c.
func BindLoopback(c net.Conn, opts *Options) (*Binding, error) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return nil, fmt.Errorf("%w: not a TCP connection", ErrUnsupportedConn)
	}
	server, err := loopbackAddr(tcp.LocalAddr())
	if err != nil {
		return nil, err
	}
	client, err := loopbackAddr(tcp.RemoteAddr())
	if err != nil {
		return nil, err
	}
	inner, peer, err := bindLoopback(client, server, opts)
	if err != nil {
		return nil, err
	}
	return &Binding{peer: peer, boundAt: time.Now(), inner: &bindingState{inner: inner}}, nil
}

// BindLoopbackServer binds the listening process at the remote end of a
// dialed loopback connection, on 127.0.0.0/8 or ::1. Call it before sending
// request bytes, check its captured process against the child the caller
// started, and re-check with Binding.Peer before trusting a reply. It uses the same pinned socket-owner
// proof as BindLoopback; the endpoint order is already correct for a dialed
// connection because its remote end is the server socket.
func BindLoopbackServer(c net.Conn, opts *Options) (*Binding, error) {
	return BindLoopback(c, opts)
}

// LoopbackCeiling reports what this platform can prove at best about the
// process behind a loopback TCP connection. It does not depend on any
// connection.
func LoopbackCeiling() Limits { return loopbackCeiling() }

// Rung is the compact proof summary a decision records: the transport, the
// platform, and the proof of the user, process and path attributes.
func (p *Peer) Rung() string {
	return fmt.Sprintf("%s/%s user=%s process=%s path=%s", p.Transport, p.Platform, p.User.Proof(), p.Process.Proof(), p.Path.Proof())
}

func loopbackAddr(a net.Addr) (netip.AddrPort, error) {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("%w: not a TCP address", ErrUnsupportedConn)
	}
	addr, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("%w: unreadable address %s", ErrUnsupportedConn, tcp.IP)
	}
	// An IPv4-mapped address is its IPv4 address; ::1, with no zone, is the
	// one IPv6 loopback address.
	addr = addr.Unmap()
	if !addr.IsLoopback() || tcp.Zone != "" {
		return netip.AddrPort{}, fmt.Errorf("%w: %s is not a loopback address (127.0.0.0/8 or ::1)", ErrRemotePeer, addr)
	}
	return netip.AddrPortFrom(addr, uint16(tcp.Port)), nil
}
