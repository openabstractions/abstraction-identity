package identity

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

func processInstancesOfImage(ctx context.Context, path, key string) ([]Process, error) {
	if path == "" {
		return nil, errors.New("identity: empty image path")
	}
	want, err := fileid.Resolve(ctx, fileid.Self, path, fileid.Options{})
	if err != nil && key == "" {
		return nil, fmt.Errorf("identity: reading the image %s: %w", path, err)
	}
	keys := map[string]bool{}
	if want.Key() != "" {
		keys[want.Key()] = true
	}
	if key != "" {
		keys[key] = true
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("identity: reading this process's account: %w", err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session); err != nil {
		return nil, fmt.Errorf("identity: reading this process's session: %w", err)
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("identity: listing processes: %w", err)
	}
	defer windows.CloseHandle(snap)
	name := filepath.Base(path)
	self := windows.GetCurrentProcessId()
	var found []Process
	var unread []error
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if entry.ProcessID == self || !fileid.SamePathName(windows.UTF16ToString(entry.ExeFile[:]), name) {
			continue
		}
		var s uint32
		if windows.ProcessIdToSessionId(entry.ProcessID, &s) != nil || s != session {
			continue
		}
		p, ok, err := imageProcess(ctx, entry.ProcessID, user.User.Sid, keys)
		switch {
		case err != nil:
			unread = append(unread, fmt.Errorf("pid %d: %w", entry.ProcessID, err))
		case ok:
			found = append(found, p)
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, fmt.Errorf("identity: listing processes: %w", err)
	}
	if len(unread) > 0 {
		return found, fmt.Errorf("identity: processes of %s not read: %w", name, errors.Join(unread...))
	}
	return found, nil
}

// imageProcess reads pid's account, creation time and image file key. ok
// is false for a process of another account or another image.
func imageProcess(ctx context.Context, pid uint32, sid *windows.SID, keys map[string]bool) (Process, bool, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Process{}, false, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return Process{}, false, err
	}
	u, err := tok.GetTokenUser()
	tok.Close()
	if err != nil {
		return Process{}, false, err
	}
	if !windows.EqualSid(u.User.Sid, sid) {
		return Process{}, false, nil
	}
	started, err := processStartTime(h)
	if err != nil {
		return Process{}, false, err
	}
	image, err := processImagePath(h)
	if err != nil {
		return Process{}, false, err
	}
	id, err := fileid.Resolve(ctx, fileid.Self, image, fileid.Options{})
	if err != nil {
		return Process{}, false, err
	}
	if !keys[id.Key()] {
		return Process{}, false, nil
	}
	return Process{PID: int(pid), StartTime: started}, true, nil
}

func watchProcessInstanceEnd(ctx context.Context, p Process) (<-chan struct{}, <-chan error, error) {
	if p.PID <= 0 || uint64(p.PID) > uint64(^uint32(0)) || p.StartTime.IsZero() {
		return nil, nil, fmt.Errorf("identity: process instance pid %d has no creation time", p.PID)
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.PID))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil, nil, fmt.Errorf("%w: pid %d runs no process", ErrPeerGone, p.PID)
	}
	if err != nil {
		return nil, nil, err
	}
	started, err := processStartTime(h)
	if err == nil && !started.Equal(time.Unix(0, p.StartTime.UnixNano())) {
		err = fmt.Errorf("%w: pid %d names another process than the one started %s", ErrPeerGone, p.PID, p.StartTime)
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, nil, err
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(h)
		return nil, nil, err
	}
	release := context.AfterFunc(ctx, func() { _ = windows.SetEvent(stop) })
	ended := make(chan struct{})
	failed := make(chan error, 1)
	go func() {
		defer windows.CloseHandle(h)
		defer windows.CloseHandle(stop)
		defer release()
		event, err := windows.WaitForMultipleObjects([]windows.Handle{h, stop}, false, windows.INFINITE)
		switch {
		case err != nil:
			failed <- fmt.Errorf("identity: the watch of pid %d failed: %w", p.PID, err)
		case event == windows.WAIT_OBJECT_0:
			close(ended)
		}
	}()
	return ended, failed, nil
}
