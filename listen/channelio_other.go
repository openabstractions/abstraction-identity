//go:build !windows

package listen

import "net"

// channelIO returns c: a Unix connection reads and writes concurrently.
func channelIO(c deadlineConn) deadlineConn { return c }

// channelNetIO returns c, as channelIO does.
func channelNetIO(c net.Conn) net.Conn { return c }
