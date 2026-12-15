//go:build linux

package identity

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// What SO_PEERPIDFD closes, and what it does not.
//
// A pidfd names a process instance. A pid belongs to its process until the
// process is reaped, and the pidfd keeps naming that process afterwards and
// reports the reap. A /proc read followed by a pidfd whose process is not yet
// reaped answered about the peer; the reuse race that makes a bare pid
// unusable for a permission decision is gone. The kernel
// derives the pidfd from the connection itself,
// so unlike LOCAL_PEERTOKEN on macOS it cannot follow a later writer: a
// process handed this socket by the peer never becomes its answer.
//
// What a pidfd does not close is execve. It follows the process across an
// exec, so a peer that connects as one program and becomes another keeps the
// same pidfd, and /proc/<pid>/exe read afterwards names the second program.
// The image path and file identity are captured at bind and compared on every
// recheck. A live connection also requires the pinned process to have stayed
// alive. The residual race is between the peer's execve and the service's Bind,
// and it is the reason Bind belongs on the line after accept.

type linuxBinding struct {
	pidfd    int
	pid      int
	exe      string
	image    *linuxUnixImage // absent for a retained TCP loopback pin
	retained bool
	// exeOf and pinned read the image path and the pidfd on recheck; nil
	// reads them through processExe and the pidfd. Tests set them to place a
	// read in the exit window.
	exeOf  func(pid int) (string, bool, error)
	pinned func() (bool, error)
}

type linuxUnixImage struct {
	path       string
	dev, inode uint64
	deleted    bool
}

func readLinuxUnixImage(pid int) (linuxUnixImage, error) {
	path, deleted, err := processExe(pid)
	if err != nil {
		return linuxUnixImage{}, err
	}
	var stat unix.Stat_t
	if err := unix.Stat("/proc/"+itoa(pid)+"/exe", &stat); err != nil {
		return linuxUnixImage{}, err
	}
	return linuxUnixImage{path: path, dev: uint64(stat.Dev), inode: uint64(stat.Ino), deleted: deleted}, nil
}

func (i linuxUnixImage) checkLocalPath() error {
	if i.deleted || !filepath.IsAbs(i.path) {
		return fmt.Errorf("the peer image has no reachable absolute path")
	}
	var stat unix.Stat_t
	if err := unix.Stat(i.path, &stat); err != nil {
		return err
	}
	if uint64(stat.Dev) != i.dev || uint64(stat.Ino) != i.inode {
		return fmt.Errorf("the peer image and its path in the service name different files")
	}
	return nil
}

// checkPathOf is checkLocalPath for the peer pid. This process itself may run
// an image the kernel marks as deleted, as after a package update replaced its
// file: its device and inode stay the pin, and only the reachable-path test is
// skipped. Every other peer needs a reachable path.
func (i linuxUnixImage) checkPathOf(pid int) error {
	if pid == os.Getpid() && i.deleted && filepath.IsAbs(i.path) {
		return nil
	}
	return i.checkLocalPath()
}

// sameImageOf reports whether a later read of pid's image names the captured
// one. For this process itself the deleted mark may appear between the reads.
func sameImageOf(pid int, captured, current linuxUnixImage) bool {
	if pid == os.Getpid() {
		return current.path == captured.path && current.dev == captured.dev && current.inode == captured.inode
	}
	return current == captured
}

func bindHandle(h Handle, opts *Options) (binder, *Peer, error) {
	fd := int(h)
	if err := requireAcceptedUnixSocket(fd); err != nil {
		return nil, nil, err
	}
	if ok, why := pidfdSupport(); !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrNoBinding, why)
	}

	pidfd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, soPeerPIDFD)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: SO_PEERPIDFD: %v", ErrNoBinding, err)
	}

	b := &linuxBinding{pidfd: pidfd, pid: -1}
	ucred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		b.release()
		return nil, nil, fmt.Errorf("%w: SO_PEERCRED: %v", ErrUnsupportedConn, err)
	}
	b.pid = int(ucred.Pid)

	live, err := b.alive()
	switch {
	case err != nil:
		b.release()
		return nil, nil, fmt.Errorf("%w: the pidfd for this connection could not be checked: %v", ErrNoBinding, err)
	case !live:
		b.release()
		return nil, nil, ErrPeerGone
	}

	image, err := readLinuxUnixImage(b.pid)
	if err != nil {
		// A peer that has exited has no image to read. A running peer
		// whose image cannot be read (PR_SET_DUMPABLE 0, hidepid) has not
		// been proved, as in recheck.
		live, liveErr := b.alive()
		b.release()
		if liveErr == nil && !live {
			return nil, nil, fmt.Errorf("%w: /proc/%d/exe: %v", ErrPeerGone, b.pid, err)
		}
		return nil, nil, fmt.Errorf("%w: /proc/%d/exe could not be read while the peer runs: %v", ErrNoBinding, b.pid, err)
	}
	firstPathErr := image.checkPathOf(b.pid)

	peer, err := ofHandle(h, opts)
	if err != nil {
		b.release()
		return nil, nil, err
	}
	current, imageErr := readLinuxUnixImage(b.pid)
	// The namespaces are read here, before the pidfd's last check, so they
	// are this process's and not a successor's.
	namespaces, namespacesErr := readProcessNamespaces(b.pid)
	var currentPathErr error
	if imageErr == nil {
		currentPathErr = current.checkPathOf(b.pid)
	}

	// The image read above and ofHandle's reads named a number, and the
	// number is freed once the peer is reaped. A pidfd whose process is not
	// yet reaped now proves no read was of a successor. A peer reaped during
	// the reads leaves nothing to bind.
	live, err = b.alive()
	switch {
	case err != nil:
		b.release()
		return nil, nil, fmt.Errorf("%w: the pidfd for this connection could not be checked after /proc was read: %v", ErrNoBinding, err)
	case !live:
		b.release()
		return nil, nil, fmt.Errorf("%w: pid %d exited while it was being bound", ErrPeerGone, b.pid)
	}
	pathProof := ProofBound
	if b.pid == os.Getpid() && image.deleted {
		pathProof = ProofPID
	}
	capturedPath, pathErr := peer.Path.AtLeast(pathProof)
	if firstPathErr != nil || imageErr != nil || currentPathErr != nil ||
		pathErr != nil || capturedPath != image.path || !sameImageOf(b.pid, image, current) {
		b.release()
		return nil, nil, fmt.Errorf("%w: the captured image and its path in the service could not be matched", ErrNoBinding)
	}
	if namespacesErr == nil {
		peer.namespaces = &namespaces
	}
	b.exe, b.image = image.path, &image
	return b, peer, nil
}

func (b *linuxBinding) recheck() error {
	// A pid number is freed when its process is reaped, and the pidfd keeps
	// naming the reaped process, so the image is read between two checks of
	// the pidfd.
	// A running peer whose image cannot be read has not been proved.
	live, err := b.alive()
	if err != nil {
		return fmt.Errorf("%w: the pidfd pinning pid %d could not be read: %v", ErrNoBinding, b.pid, err)
	}
	if !live {
		return b.afterExit()
	}
	var image linuxUnixImage
	var pathErr error
	if b.image == nil {
		image.path, _, err = b.processImage()
	} else {
		image, err = readLinuxUnixImage(b.pid)
		if err == nil {
			pathErr = image.checkPathOf(b.pid)
		}
	}
	// The image read named a number; the pidfd read after it says whether the
	// number still belonged to the pinned process.
	live, liveErr := b.alive()
	if liveErr != nil {
		return fmt.Errorf("%w: the pidfd pinning pid %d could not be read: %v", ErrNoBinding, b.pid, liveErr)
	}
	if !live {
		return b.afterExit()
	}
	if err != nil {
		// A process that has exited but is not yet reaped keeps its number
		// and loses its image; the pidfd reports that exit.
		if exited, perr := pidfdExited(b.pidfd); perr == nil && exited {
			return b.afterExit()
		}
		// A process whose every thread has begun to exit has lost its image
		// before its pidfd signals; it is answered as an exited one.
		if exitingPeer(b.pid, b.alive, nil) {
			if b.retained {
				return b.afterExit()
			}
			return peerExited(b.pid, "a Unix socket peer")
		}
		// The process may have finished exiting, and been reaped, before its
		// thread flags were read; the pidfd then reads it exited.
		if live, err := b.alive(); err == nil && !live {
			return b.afterExit()
		}
		return fmt.Errorf("%w: /proc/%d/exe could not be read while the pinned process still runs: %v", ErrNoBinding, b.pid, err)
	}
	if image.path != b.exe {
		return fmt.Errorf("%w: it was %s when this connection was accepted and is %s now",
			ErrPeerMoved, strconvQuote(b.exe), strconvQuote(image.path))
	}
	if b.image != nil && (!sameImageOf(b.pid, *b.image, image) || pathErr != nil) {
		return fmt.Errorf("%w: the captured executable no longer matches its file identity at the service path", ErrPeerMoved)
	}
	return nil
}

func (b *linuxBinding) afterExit() error {
	if b.retained {
		return nil // the independent pin still describes its historical capture
	}
	return ErrPeerGone
}

func (b *linuxBinding) processImage() (string, bool, error) {
	if b.exeOf != nil {
		return b.exeOf(b.pid)
	}
	return processExe(b.pid)
}

func (b *linuxBinding) alive() (bool, error) {
	if b.pinned != nil {
		return b.pinned()
	}
	live, err := pidfdAlive(b.pidfd, b.pid)
	if err != nil || !live || (b.retained && b.image == nil) {
		return live, err
	}
	exited, err := pidfdExited(b.pidfd)
	return !exited && err == nil, err
}

func (b *linuxBinding) release() error {
	if b.pidfd < 0 {
		return nil
	}
	err := unix.Close(b.pidfd)
	b.pidfd = -1
	return err
}
