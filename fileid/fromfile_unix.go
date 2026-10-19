//go:build darwin || linux

package fileid

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// FromFile describes a duplicate of an already-open descriptor. The caller
// retains f; the returned Handle owns its duplicate. The duplicate is the
// only syscall before the volume is admitted through the descriptor, within
// the earlier of ctx's deadline and the volume deadline, and a volume that
// is not local is refused with a *NotLocalPathError, as Open refuses the same
// folder (ID-D4). It then reads the descriptor's identity and final path,
// refuses a symbolic link object with ErrLink, and performs no ancestor walk
// or authority check. Its access stays the descriptor's.
func FromFile(ctx context.Context, f *os.File) (Handle, error) {
	if f == nil {
		return Handle{}, ErrNoFile
	}
	if err := ctx.Err(); err != nil {
		return Handle{}, err
	}
	duplicate, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return Handle{}, &pathError{op: "duplicate", path: f.Name(), err: err}
	}
	return describeContext(ctx, duplicate, f.Name())
}

// localHandle applies the network marker to h's recorded path, which can
// only refuse, and reads nothing: describe admitted the descriptor's volume
// when h was made (CAS-LOCAL-HANDLE ruling 9).
func localHandle(_ context.Context, h Handle) error {
	if markedNetwork(h.id.path) {
		return &NotLocalPathError{Path: h.id.path, Reason: "a network volume"}
	}
	return nil
}
