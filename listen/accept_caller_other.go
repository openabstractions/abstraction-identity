//go:build !windows

package listen

// acceptCaller is the caller of a connection just accepted, before it sends
// a byte. A Unix connection is named by the binding taken at accept, whose
// code check may still run. A connection without a binding is not named.
func acceptCaller(c Conn) (RequestCaller, bool) {
	u, ok := c.(*unixConn)
	if !ok {
		return RequestCaller{}, false
	}
	return u.caller, u.named
}
