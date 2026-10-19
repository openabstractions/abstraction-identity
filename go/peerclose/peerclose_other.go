//go:build !windows

package peerclose

import "net"

// Watch returns c: reads on this platform report a peer's close.
func Watch(c net.Conn) net.Conn { return c }
