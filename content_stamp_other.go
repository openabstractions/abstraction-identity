//go:build !unix && !windows

package identity

// contentStamp has no key on a platform without file identity.
func contentStamp(string) (string, bool) { return "", false }
