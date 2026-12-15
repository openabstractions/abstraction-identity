//go:build !windows

package listen

import (
	"testing"
)

// A Unix connection is named when Accept returns it, before its code check
// ends, and by the same caller its binding names.
func TestAcceptNamesTheCallerBeforeItsCodeCheckEnds(t *testing.T) {
	path := framedEndpoint(t)
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for range 50 {
		client, err := Dial(path)
		if err != nil {
			t.Fatal(err)
		}
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		caller, named := acceptCaller(c)
		if !named {
			t.Fatal("an accepted connection of this program is not named")
		}
		b, err := c.Bind()
		if err != nil {
			t.Fatal(err)
		}
		if bound := CallerOf(b.Captured()); bound != caller {
			t.Fatalf("accept named %+v, the binding names %+v", caller, bound)
		}
		c.Close()
		client.Close()
	}
}
