//go:build !windows && !linux && !darwin

package identity

import (
	"fmt"
	"runtime"
)

func bindInheritedServer(Handle, TreeContains) (binder, *Peer, error) {
	return nil, nil, fmt.Errorf("%w: inherited AF_UNIX endpoint binding on %s", ErrNoBinding, runtime.GOOS)
}
