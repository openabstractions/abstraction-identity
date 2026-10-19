//go:build windows

package identity

import (
	"net"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// inheritSocket marks the connected socket inheritable and names it in the
// child's handle list, so the child holds the same socket after this process
// exits. It returns the handle value the child holds it under.
func inheritSocket(cmd *exec.Cmd, c *net.TCPConn) (uintptr, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var h uintptr
	if err := raw.Control(func(fd uintptr) { h = fd }); err != nil {
		return 0, err
	}
	if err := windows.SetHandleInformation(windows.Handle(h), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return 0, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(h)}}
	return h, nil
}

// shutdownInherited stops sending on an inherited socket.
func shutdownInherited(h uintptr) error { return windows.Shutdown(windows.Handle(h), windows.SHUT_WR) }
