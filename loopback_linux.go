//go:build linux

package identity

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The Linux loopback binding reads the socket-owner records procfs keeps.
//
// /proc/net/tcp lists each IPv4 TCP socket with its four-tuple, state, owning
// uid and inode, and /proc/net/tcp6 each IPv6 one in the same columns. The uid is the credential the kernel attached to the socket
// when it was created, and no later holder changes it. The process is not
// recorded anywhere: a socket is an open file, and the only way to learn which
// process holds it is to read every same-uid process's descriptor table for a
// link to socket:[inode]. Descriptors of other users cannot be read, and a
// socket owned by another uid is refused before that question arises.
//
// That scan answers a question about numbers, so the binding pins the one
// holder it finds with pidfd_open, reads its descriptor table again and
// captures its image path, and checks the pin after those reads. A socket held by more than one process is
// refused, because a descriptor that has been passed or inherited names no
// single program; so is a socket whose holder later changes, or whose holder
// exec's another image.
//
// A recheck asks the holder question whenever a descriptor still holds the
// socket, whatever its TCP state. A half-closed connection (FIN_WAIT_1,
// FIN_WAIT_2, CLOSE_WAIT) still carries data one way, so a socket passed on and
// then half-closed is a moved socket like an established one. Once the last
// descriptor closes, the kernel orphans the socket and /proc/net/tcp reports
// inode zero: no process can read or write it, and the recheck answers as for
// a closed connection.
//
// A pid number does not stay reserved while a pidfd names its process: the
// number is freed when the process is reaped and can be given to another. The
// recheck reads the pinned pidfd after the scan and the image read, and refuses
// unless the pidfd still names that number, which proves both reads were of
// the pinned process.
//
// The scan reads only descriptor tables it may inspect. A same-uid process
// that has turned off its own inspection (prctl PR_SET_DUMPABLE 0) shows a
// root-owned /proc/<pid> and no readable descriptor table, so a socket it holds
// beside the bound process is invisible here; see ID-T4 in CONTRACT.md.

type loopbackLinuxBinding struct {
	client, server netip.AddrPort
	inode          uint64
	uid            int
	pidfd          int
	pid            int
	exe            string
	// file is the device and inode of the image the process ran at bind,
	// when its path named that file; a recheck requires the same file.
	file *linuxUnixImage
	// table and scan read the socket table and the descriptor tables on
	// recheck; nil reads them through socketRow and holders. Tests set them
	// to inject a failed read.
	table func(client, server netip.AddrPort) (tcpRow, bool, error)
	scan  func(inode uint64, uid int) ([]int, error)
	// image, pinned and exited read the image path and the pidfd on
	// recheck; nil reads them through processExe, pidfdAlive and
	// pidfdExited. Tests set them to place a read in the exit window.
	image  func(pid int) (string, bool, error)
	pinned func() (bool, error)
	exited func() (bool, error)
}

func (b *loopbackLinuxBinding) socketRow() (tcpRow, bool, error) {
	if b.table != nil {
		return b.table(b.client, b.server)
	}
	return socketRow(b.client, b.server)
}

func (b *loopbackLinuxBinding) holders() ([]int, error) {
	if b.scan != nil {
		return b.scan(b.inode, b.uid)
	}
	return holders(b.inode, b.uid)
}

// unreadTable refuses a recheck whose socket table could not be read.
func (b *loopbackLinuxBinding) unreadTable(err error) error {
	return fmt.Errorf("%w: /proc/net/tcp could not be read to recheck %s: %v", ErrNoBinding, b.client, err)
}

var pidfdOpenSupport = sync.OnceValues(func() (bool, string) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false, "pidfd_open is unavailable on this kernel (" + err.Error() + "); it needs Linux 5.3, and without it a scanned pid cannot be pinned"
	}
	unix.Close(fd)
	return true, ""
})

func loopbackCeiling() Limits {
	ok, why := pidfdOpenSupport()
	binding := "/proc/net/tcp names the client socket's inode and owning uid; the one same-uid process whose descriptor table holds that inode is pinned with pidfd_open and its image path captured, and a socket held by two processes, or later by another, established or half-closed, is refused as moved"
	path := ProofBound
	if !ok {
		binding = why + ", so this machine cannot bind a loopback peer"
		path = ProofNone
	}
	return Limits{
		Platform:  "linux",
		Transport: TransportLoopback,
		Bindable:  ok,
		Binding:   binding,
		Stronger:  "unix: SO_PEERCRED and SO_PEERPIDFD are stamped onto the connection itself, so the process needs no scan",
		Best: Need{
			User:    ProofKernel,
			Process: path,
			Path:    path,
			Package: path,
			Code:    ProofNone,
		},
		Why: map[string]string{
			"user":    "the uid /proc/net/tcp reports is the credential the kernel attached to the socket when it was created",
			"process": "found by scanning same-uid descriptor tables for the socket inode, then pinned with pidfd_open, scanned again and checked through the pin after the reads",
			"path":    "/proc/<pid>/exe read between two checks of the pidfd; a path is a name, not an identity",
			"package": "a sandbox application id read between two checks of the pidfd; " + whyPackageAdvisory,
			"code":    whyNoCode,
		},
	}
}

type tcpRow struct {
	established bool
	uid         int
	inode       uint64
}

// orphaned reports a socket no descriptor holds: one its last holder closed,
// or a TIME_WAIT row. An established row with inode zero is a connection still
// waiting in a listener's accept queue, which is a different socket from any
// that was bound.
func (r tcpRow) orphaned() bool { return r.inode == 0 && !r.established }

// procAddr parses the %08X:%04X form /proc/net/tcp prints, and the
// %08X%08X%08X%08X:%04X form /proc/net/tcp6 prints: the address as the
// host-order integers of each four of its network-order bytes, and the port
// in host order.
func procAddr(s string) (netip.AddrPort, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok || len(host) != 8 && len(host) != 32 {
		return netip.AddrPort{}, false
	}
	var b [16]byte
	for i := 0; i < len(host)/8; i++ {
		word, err := strconv.ParseUint(host[i*8:i*8+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(b[i*4:], uint32(word))
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	if len(host) == 8 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[:4])), uint16(p)), true
	}
	return netip.AddrPortFrom(netip.AddrFrom16(b), uint16(p)), true
}

// socketRow finds the row whose local end is client and remote end is server,
// in /proc/net/tcp for an IPv4 connection and /proc/net/tcp6 for one on ::1.
func socketRow(client, server netip.AddrPort) (tcpRow, bool, error) {
	table := "/proc/self/net/tcp"
	if client.Addr().Is6() {
		table = "/proc/self/net/tcp6"
	}
	data, err := os.ReadFile(table)
	if err != nil {
		return tcpRow{}, false, err
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, ok1 := procAddr(f[1])
		remote, ok2 := procAddr(f[2])
		if !ok1 || !ok2 || local != client || remote != server {
			continue
		}
		state, _ := strconv.ParseUint(f[3], 16, 8)
		uid, err1 := strconv.Atoi(f[7])
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil {
			return tcpRow{}, false, fmt.Errorf("/proc/net/tcp row for %s is not in the expected form", client)
		}
		return tcpRow{established: state == 1, uid: uid, inode: inode}, true, nil
	}
	return tcpRow{}, false, nil
}

// holds reports whether pid's descriptor table has a link to the socket inode.
func holds(pid int, link string) bool {
	dir := "/proc/" + itoa(pid) + "/fd"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if target, err := os.Readlink(dir + "/" + e.Name()); err == nil && target == link {
			return true
		}
	}
	return false
}

// holders lists the processes of uid whose descriptor tables hold the socket.
func holders(inode uint64, uid int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	link := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		var st unix.Stat_t
		if unix.Stat("/proc/"+e.Name(), &st) != nil || int(st.Uid) != uid {
			continue
		}
		if holds(pid, link) {
			out = append(out, pid)
		}
	}
	return out, nil
}

func bindLoopback(client, server netip.AddrPort, opts *Options) (binder, *Peer, error) {
	if ok, why := pidfdOpenSupport(); !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrNoBinding, why)
	}
	row, found, err := socketRow(client, server)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: /proc/net/tcp: %v", ErrNoBinding, err)
	}
	if !found {
		return nil, nil, fmt.Errorf("%w: /proc/net/tcp has no row for %s -> %s", ErrPeerGone, client, server)
	}
	if row.uid != os.Getuid() {
		return nil, nil, fmt.Errorf("%w: the client socket belongs to uid %d; only same-uid descriptor tables can be read", ErrNoBinding, row.uid)
	}
	// Before accept associates the established kernel socket with a file,
	// /proc reports inode zero. No descriptor scan can prove a holder then.
	if row.established && row.inode == 0 {
		return nil, nil, fmt.Errorf("%w: the established kernel socket has no descriptor inode", ErrPeerPending)
	}
	pids, err := holders(row.inode, row.uid)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: scanning /proc: %v", ErrNoBinding, err)
	}
	switch {
	case len(pids) == 0:
		return nil, nil, fmt.Errorf("%w: no process of uid %d holds the client socket", ErrPeerPending, row.uid)
	case len(pids) > 1:
		return nil, nil, fmt.Errorf("%w: processes %v all hold the client socket; a passed or inherited socket names no single program", ErrPeerMoved, pids)
	}
	pid := pids[0]
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: pidfd_open(%d): %v", ErrPeerGone, pid, err)
	}
	b := &loopbackLinuxBinding{client: client, server: server, inode: row.inode, uid: row.uid, pidfd: pidfd, pid: pid}
	fail := func(err error) (binder, *Peer, error) { b.release(); return nil, nil, err }
	// The pin names the process the scan found, if it was not yet reaped.
	// The reads below name the number again, and the pidfd is checked after
	// them.
	if live, err := pidfdAlive(pidfd, pid); err != nil || !live {
		return fail(fmt.Errorf("%w: pid %d exited while it was being pinned", ErrPeerGone, pid))
	}
	if !holds(pid, "socket:["+strconv.FormatUint(row.inode, 10)+"]") {
		return fail(fmt.Errorf("%w: pid %d no longer holds the client socket once pinned", ErrPeerMoved, pid))
	}
	read := procPID(pid)
	exe, deleted, err := processExe(read)
	if err != nil {
		return fail(fmt.Errorf("%w: /proc/%d/exe: %v", ErrPeerGone, pid, err))
	}
	b.exe = exe
	started, startErr := processStartTime(read)
	if startErr != nil {
		return fail(fmt.Errorf("%w: pid %d start time could not be read: %v", ErrNoBinding, pid, startErr))
	}
	// An image the kernel does not mark deleted is held as a Unix socket
	// peer's is: the file at its path is the file the process runs, and the
	// process-instance record keeps it through the pidfd, so its digest is
	// read through the running process. A record that could not be made
	// leaves the image unread.
	var record *instance
	recordUnread := false
	if !deleted {
		image, err := readLinuxUnixImage(read)
		if err != nil {
			return fail(fmt.Errorf("%w: /proc/%d/exe: %v", ErrPeerGone, pid, err))
		}
		if image.path != exe || image.checkPathOf(pid) != nil {
			return fail(fmt.Errorf("%w: the captured image and its path in the service could not be matched", ErrNoBinding))
		}
		b.file = &image
		first, entry, ok := firstImage(pidfd, pid, started.UnixNano(), exe)
		switch {
		case !ok:
			recordUnread = true
		case first != exe:
			return fail(fmt.Errorf("%w: pid %d was first captured running %s and runs %s now", ErrNoBinding, pid, strconvQuote(first), strconvQuote(exe)))
		default:
			record = entry
		}
	}
	if connectedAt := opts.connectedAt(); startedAfterConnection(read, started, connectedAt) {
		return fail(fmt.Errorf("%w: pid %d started at %s, after this connection existed at %s", ErrPeerMoved, pid, started.Format(time.RFC3339Nano), connectedAt.Format(time.RFC3339Nano)))
	}
	user := User{Kind: "posix", UID: row.uid, GID: -1}
	var st unix.Stat_t
	if unix.Stat("/proc/"+itoa(read), &st) == nil {
		user.GID = int(st.Gid)
	}
	pkg, pkgWhy := sandboxPackage(read)
	if err := b.recheck(); err != nil {
		return fail(err)
	}
	// A recheck that finds the connection closed answers without reading
	// the pidfd. Every read above named a number, and a pidfd whose process
	// is not yet reaped proves none was of a successor.
	if live, err := pidfdAlive(pidfd, pid); err != nil {
		return fail(fmt.Errorf("%w: the pidfd pinning pid %d could not be checked after /proc was read: %v", ErrNoBinding, pid, err))
	} else if !live {
		return fail(fmt.Errorf("%w: pid %d exited while it was being bound", ErrPeerGone, pid))
	}
	p := &Peer{Platform: "linux", Transport: TransportLoopback, ObservedAt: time.Now(), Code: unknown[Code]("code", whyNoCode)}
	if record != nil {
		p.image = record
	}
	p.imageUnread = recordUnread
	p.User = attr("user", user, ProofKernel, "the uid /proc/net/tcp reports is the credential the kernel attached to the socket when it was created; the gid is the pinned holder's")
	p.Process = attr("process", Process{PID: pid, StartTime: started}, ProofBound,
		"the one same-uid process whose descriptor table holds the client socket, pinned with pidfd_open, scanned again and checked through the pin after the reads")
	if deleted {
		p.Path = attr("path", exe, ProofPID, "the peer's executable has been unlinked since it started, so this path no longer refers to the file it is running")
	} else {
		p.Path = attr("path", exe, ProofBound, "read between two checks of the pidfd; a path is a name, not an identity - see CONTRACT.md")
	}
	if name, why := pkg, pkgWhy; name == "" {
		p.Package = unknown[string]("package", why)
	} else {
		p.Package = attr("package", name, ProofBound, why+"; "+whyPackageAdvisory)
		if s, ok := sandboxOf(name); ok {
			p.Sandbox = attr("sandbox", s, ProofBound, why+"; "+whyPackageAdvisory)
		}
	}
	p.note("transport: a loopback TCP connection carries no credentials; the process came from a descriptor-table scan")
	return b, p, nil
}

func (b *loopbackLinuxBinding) recheck() error {
	// pause separates two reads that wait for the kernel to finish a step of
	// a closing or exiting client.
	pause := func() { time.Sleep(time.Millisecond) }
	// An unreadable table proves nothing about the peer and is refused.
	row, found, err := b.socketRow()
	if err != nil {
		return b.unreadTable(err)
	}
	if !found || row.orphaned() {
		// No descriptor holds the socket: every holder has closed it, which
		// contradicts nothing about who opened it.
		return nil
	}
	if row.inode != b.inode {
		return fmt.Errorf("%w: %s is now socket inode %d; it was %d when the connection was accepted", ErrPeerMoved, b.client, row.inode, b.inode)
	}
	pids, err := b.holders()
	if err != nil {
		return fmt.Errorf("%w: scanning /proc for the holder of %s: %v", ErrNoBinding, b.client, err)
	}
	// A peer may close between the socket-table read and descriptor scan. A
	// second table read distinguishes that teardown from a socket whose
	// holder unexpectedly vanished. An exiting process drops its descriptor
	// table a moment before the kernel closes the files in it, so a socket
	// with no holder is looked at again, briefly, before it is refused.
	for attempt := 0; len(pids) == 0 && attempt < emptyHolderAttempts; attempt++ {
		again, still, err := b.socketRow()
		if err != nil {
			return b.unreadTable(err)
		}
		closed, err := b.emptyHolderRescan(again, still)
		if closed || err != nil {
			return err
		}
		if attempt+1 == emptyHolderAttempts {
			break
		}
		pause()
		if pids, err = b.holders(); err != nil {
			return fmt.Errorf("%w: scanning /proc for the holder of %s: %v", ErrNoBinding, b.client, err)
		}
	}
	if len(pids) != 1 || pids[0] != b.pid {
		return fmt.Errorf("%w: the client socket is now held by %v; it was held by pid %d alone when the connection was accepted", ErrPeerMoved, pids, b.pid)
	}
	current, exeErr := b.processImage()
	exe := current.path
	// The scan and the image read named a number. The pidfd taken at accept
	// still naming that number proves the number belonged to the pinned
	// process through both reads.
	live, err := b.alive()
	if err != nil {
		return fmt.Errorf("%w: the pidfd pinning pid %d could not be read to recheck %s: %v", ErrNoBinding, b.pid, b.client, err)
	}
	if !live || exeErr != nil {
		// An honest client can close, exit and be reaped while the scan runs.
		// A third table read that finds no descriptor holding the socket is
		// that close.
		if closed, err := b.closedSince(); closed || err != nil {
			return err
		}
	}
	if !live {
		return fmt.Errorf("%w: the process pinned as pid %d has exited, and pid %d now names another process that holds the client socket", ErrPeerMoved, b.pid, b.pid)
	}
	if exeErr != nil {
		// Linux releases an exiting process's memory, and with it the image
		// path, before it closes the files or signals the pidfd.
		if exitingPeer(b.pid, b.alive, pause) {
			return peerExited(b.pid, b.client.String())
		}
		// The process may have finished exiting, and been reaped, before its
		// thread flags were read. The pidfd and the socket table then answer
		// as they do above.
		if answered, err := b.finishedExiting(); answered {
			return err
		}
		return fmt.Errorf("%w: /proc/%d/exe could not be read to recheck %s: %v", ErrNoBinding, b.pid, b.client, exeErr)
	}
	if exe != b.exe {
		return fmt.Errorf("%w: pid %d was %s when this connection was accepted and is %s now", ErrPeerMoved, b.pid, strconvQuote(b.exe), strconvQuote(exe))
	}
	if b.file != nil && b.image == nil && (current.dev != b.file.dev || current.inode != b.file.inode) {
		return fmt.Errorf("%w: pid %d runs another file at %s than when this connection was accepted", ErrPeerMoved, b.pid, strconvQuote(exe))
	}
	return nil
}

// emptyHolderAttempts bounds the table reads a recheck makes for a socket
// whose descriptor scan finds no holder.
const emptyHolderAttempts = 3

// closedSince reads the socket table again and reports whether no descriptor
// holds the socket any more.
func (b *loopbackLinuxBinding) closedSince() (bool, error) {
	row, found, err := b.socketRow()
	if err != nil {
		return false, b.unreadTable(err)
	}
	return !found || row.orphaned(), nil
}

// emptyHolderRescan classifies the second table observation after the holder
// scan found no descriptor. An orphaned row is closed; a same-inode row,
// established or half-closed, still needs a holder.
func (b *loopbackLinuxBinding) emptyHolderRescan(row tcpRow, found bool) (closed bool, err error) {
	if !found || row.orphaned() {
		return true, nil
	}
	if row.inode != b.inode {
		return false, fmt.Errorf("%w: %s is now socket inode %d; it was %d when the connection was accepted", ErrPeerMoved, b.client, row.inode, b.inode)
	}
	return false, nil
}

// finishedExiting asks the pidfd whether the pinned process has exited, and
// then whether its number is still its own. It answers only for a process
// that has exited: nil when no descriptor holds the socket any more, which is
// its close, and ErrPeerMoved when the socket is still held. A failed read
// answers ErrNoBinding. A process the pidfd shows running is left unanswered.
func (b *loopbackLinuxBinding) finishedExiting() (bool, error) {
	exited, err := b.exitedPin()
	if err != nil {
		return true, fmt.Errorf("%w: the pidfd pinning pid %d could not be polled to recheck %s: %v", ErrNoBinding, b.pid, b.client, err)
	}
	live, err := b.alive()
	if err != nil {
		return true, fmt.Errorf("%w: the pidfd pinning pid %d could not be read to recheck %s: %v", ErrNoBinding, b.pid, b.client, err)
	}
	if !exited && live {
		return false, nil
	}
	if closed, err := b.closedSince(); closed || err != nil {
		return true, err
	}
	return true, fmt.Errorf("%w: the process pinned as pid %d has exited, and the client socket is still held", ErrPeerMoved, b.pid)
}

// processImage reads the image path, and the device and inode of the file
// the process runs when bind held one.
func (b *loopbackLinuxBinding) processImage() (linuxUnixImage, error) {
	if b.image != nil {
		path, deleted, err := b.image(b.pid)
		return linuxUnixImage{path: path, deleted: deleted}, err
	}
	if b.file == nil {
		path, deleted, err := processExe(b.pid)
		return linuxUnixImage{path: path, deleted: deleted}, err
	}
	return readLinuxUnixImage(b.pid)
}

func (b *loopbackLinuxBinding) exitedPin() (bool, error) {
	if b.exited != nil {
		return b.exited()
	}
	return pidfdExited(b.pidfd)
}

func (b *loopbackLinuxBinding) alive() (bool, error) {
	if b.pinned != nil {
		return b.pinned()
	}
	return pidfdAlive(b.pidfd, b.pid)
}

func (b *loopbackLinuxBinding) release() error {
	if b.pidfd < 0 {
		return nil
	}
	err := unix.Close(b.pidfd)
	b.pidfd = -1
	return err
}
