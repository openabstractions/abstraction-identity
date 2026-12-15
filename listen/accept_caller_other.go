//go:build !windows

package listen

// acceptCaller is the caller of a connection just accepted, before it sends
// a byte. A Unix connection's binding is taken at accept and owned by the
// connection, so it is read here and left open. A connection without one is
// not named.
func acceptCaller(c Conn) (RequestCaller, bool) {
	u, ok := c.(*unixConn)
	if !ok || u.err != nil || u.binding == nil {
		return RequestCaller{}, false
	}
	return CallerOf(u.binding.Captured()), true
}
