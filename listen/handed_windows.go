//go:build windows

package listen

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// HandedPipe is the engine channel's pipe on Windows: one instance of this transport
// under a random name, with this account's door, the first instance claim
// and an instance limit of one, whose client end this process opens itself at
// identification-only impersonation level before the name is ever given out.
// The instance then admits no second client. server is this process's end,
// overlapped; client is the end the launcher hands one engine through its
// start's handle list. client is not inheritable until the caller marks it.
// server reads while it writes.
func HandedPipe() (server Conn, client windows.Handle, err error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, 0, fmt.Errorf("listen: a pipe name: %w", err)
	}
	name := `\\.\pipe\oa-engine-` + hex.EncodeToString(random[:])
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, 0, err
	}
	sa, err := ownAccountOnly()
	if err != nil {
		return nil, 0, err
	}
	h, _, callErr := createNamedPipe.Call(uintptr(unsafe.Pointer(n)), pipeAccessDuplex|fileFlagOverlapped|fileFlagFirstPipe, pipeRejectRemote,
		1, 65536, 65536, 0, uintptr(unsafe.Pointer(sa)))
	if syscall.Handle(h) == syscall.InvalidHandle {
		return nil, 0, fmt.Errorf("listen: create the engine pipe: %w", callErr)
	}
	serverHandle := windows.Handle(h)
	client, err = windows.CreateFile(n, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, 0, errors.Join(fmt.Errorf("listen: open the engine pipe's client end: %w", err), windows.CloseHandle(serverHandle))
	}
	// The client is already connected, so the connect completes at once.
	var o windows.Overlapped
	if err := windows.ConnectNamedPipe(serverHandle, &o); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil, 0, errors.Join(fmt.Errorf("listen: connect the engine pipe: %w", err), windows.CloseHandle(client), windows.CloseHandle(serverHandle))
	}
	end := newChannelPipe(fileConn{os.NewFile(uintptr(serverHandle), name)})
	if end == nil {
		return nil, 0, errors.Join(errors.New("listen: the engine pipe's end could not be made"), windows.CloseHandle(client), windows.CloseHandle(serverHandle))
	}
	return end, client, nil
}
