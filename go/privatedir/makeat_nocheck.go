//go:build !windows && !unix

package privatedir

import (
	"context"
	"errors"

	"github.com/openabstractions/abstraction-identity/fileid"
)

func makeAt(context.Context, fileid.Handle, string) (fileid.Handle, error) {
	return fileid.Handle{}, errors.ErrUnsupported
}
