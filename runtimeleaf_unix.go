//go:build linux || darwin

package identity

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// parentHold is empty on Linux and macOS: this process exits with its
// parent (watchParent), so the parent's id stays unreused while it serves.
type parentHold struct{}

// proveParent reads the parent process id and arranges this process's exit
// when that parent exits. A launcher handle is a Windows form and refused.
func proveParent(_ string, launcherPresent bool) (*startingParent, error) {
	if launcherPresent {
		return nil, fmt.Errorf("%s names a Windows handle", LauncherVariable)
	}
	parent, err := ParentProcess()
	if err != nil {
		return nil, err
	}
	if err := watchParent(parent.PID); err != nil {
		return nil, err
	}
	return &startingParent{process: parent}, nil
}

func closeInherited(fd uintptr) {
	//unchecked: a descriptor this process refuses to adopt is released; nothing else uses it
	os.NewFile(fd, "runtime-leaf").Close()
}

// adoptListener takes the inherited AF_UNIX listener at descriptor fd.
func adoptListener(fd uintptr) (net.Listener, error) {
	f := os.NewFile(fd, "runtime-leaf")
	l, err := net.FileListener(f)
	//unchecked: FileListener holds its own duplicate; the inherited descriptor is released either way
	f.Close()
	return l, err
}

// bindLeafConn binds c as any accepted AF_UNIX connection (SO_PEERCRED,
// LOCAL_PEERPID) and admits it only when the kernel names the parent.
func bindLeafConn(c net.Conn, parent *startingParent, opts *Options) (*Binding, error) {
	b, err := BindConn(c, opts)
	if err != nil {
		return nil, err
	}
	peer, err := b.Peer()
	if err == nil {
		proc, _ := peer.Process.Get()
		err = leafAdmits(proc.PID, parent)
	}
	if err != nil {
		//unchecked: the refusal is the error returned
		b.Close()
		return nil, err
	}
	return b, nil
}

// holdSelf holds nothing: this process does not outlive itself.
func holdSelf() (parentHold, error) { return parentHold{}, nil }

// forbidInherit sets FD_CLOEXEC on fd.
func forbidInherit(fd uintptr) error {
	_, err := unix.FcntlInt(fd, unix.F_SETFD, unix.FD_CLOEXEC)
	return err
}
