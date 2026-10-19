//go:build !windows && !linux && !darwin

package identity

import (
	"errors"
	"net"
)

type parentHold struct{}

// proveParent refuses: this platform has no parent-exit rule for a
// provider's runtime leaf, and such a provider serves no designated
// runtime channel.
func proveParent(string, bool) (*startingParent, error) {
	return nil, errors.New("a runtime leaf is unsupported on this platform")
}

func closeInherited(uintptr) {}

func adoptListener(uintptr) (net.Listener, error) { return nil, ErrUnimplemented }

func bindLeafConn(net.Conn, *startingParent, *Options) (*Binding, error) {
	return nil, ErrUnimplemented
}

func holdSelf() (parentHold, error) { return parentHold{}, ErrUnimplemented }

func forbidInherit(uintptr) error { return nil }
