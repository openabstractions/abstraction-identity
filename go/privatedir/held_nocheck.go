//go:build !windows && !unix

package privatedir

import (
	"runtime"

	"github.com/openabstractions/abstraction-identity/fileid"
)

func checkHeldParent(parent fileid.Handle) error {
	return sharedRefusal(parent, "no owner check on "+runtime.GOOS)
}

func checkOwnNamespace(fileid.Handle) error { return nil }
