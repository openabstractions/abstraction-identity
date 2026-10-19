//go:build linux || darwin

package identity

import (
	"net"
	"os/exec"

	"golang.org/x/sys/unix"
)

// inheritSocket gives the child a duplicate of the connected socket as its
// next descriptor after 2, so the child holds the same socket after this
// process exits. It returns the descriptor the child holds it under.
func inheritSocket(cmd *exec.Cmd, c *net.TCPConn) (uintptr, error) {
	f, err := c.File()
	if err != nil {
		return 0, err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	return uintptr(2 + len(cmd.ExtraFiles)), nil
}

// shutdownInherited stops sending on an inherited socket.
func shutdownInherited(h uintptr) error { return unix.Shutdown(int(h), unix.SHUT_WR) }
