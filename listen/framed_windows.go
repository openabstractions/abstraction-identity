package listen

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func writeSignalsClosedPeerPlatform(err error) bool {
	return errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)
}

func dialFramed(ctx context.Context, name string) (net.Conn, error) {
	if !strings.HasPrefix(name, `\\.\pipe\`) || len(name) <= len(`\\.\pipe\`) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("expected local named pipe")}
	}
	return dialPipeContext(ctx, name, false)
}
func dialPipeContext(ctx context.Context, name string, legacy bool) (net.Conn, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Individual client data rights omit FILE_CREATE_PIPE_INSTANCE, which
		// GENERIC_WRITE would implicitly request on a named pipe.
		h, err := windows.CreateFile(n, windows.FILE_GENERIC_READ|(windows.FILE_GENERIC_WRITE&^windows.FILE_APPEND_DATA), windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, identifyOnly|windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			if ctx.Err() != nil {
				windows.CloseHandle(h)
				return nil, ctx.Err()
			}
			file, _, err := adoptPipeFile(syscall.Handle(h), name)
			if err != nil {
				return nil, err
			}
			return channelNetIO(fileConn{file}), nil
		}
		if !errors.Is(err, errPipeBusy) {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		if legacy {
			if r, _, err := waitNamedPipe.Call(uintptr(unsafe.Pointer(n)), busyWait); r == 0 {
				return nil, &fs.PathError{Op: "open", Path: name, Err: err}
			}
			continue
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

var peekNamedPipe = kernel32.NewProc("PeekNamedPipe")

// idleIntact reports whether a pooled pipe has nothing to read and has not
// been ended: a byte waiting is the server's closing marker, and a failed peek
// is a server that closed.
func idleIntact(c net.Conn) bool {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	intact := false
	err = raw.Control(func(fd uintptr) {
		var available uint32
		//unchecked: Call's error is the raw GetLastError, not meaningful without a failed primary return, which is checked below
		r, _, _ := peekNamedPipe.Call(fd, 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
		intact = r != 0 && available == 0
	})
	return err == nil && intact
}
