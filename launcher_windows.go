//go:build windows

package identity

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/internal/creation"
)

// maxSnapshotProcesses bounds one walk of the process snapshot.
const maxSnapshotProcesses = 65536

// snapshotParent reads pid's parent id from a fresh process snapshot: the id
// the kernel recorded when pid's process was created. The process it names
// may since have exited and its id been reused; launcherOf decides that.
var snapshotParent = func(pid uint32) (uint32, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	err = windows.Process32First(snapshot, &entry)
	for count := 0; err == nil && count < maxSnapshotProcesses; count++ {
		if entry.ProcessID == pid {
			return entry.ParentProcessID, nil
		}
		err = windows.Process32Next(snapshot, &entry)
	}
	return 0, fmt.Errorf("%w: pid %d is not in the process snapshot", ErrNoLauncher, pid)
}

func launcherOf(child Process, opts *Options) (*Peer, error) {
	// The child is held open while its parent is read, and must still be
	// the process created at child.StartTime: a walk past a launcher that
	// exited would otherwise read the parent of whatever reused its id.
	held, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.PID))
	if err != nil {
		return nil, fmt.Errorf("%w: pid %d could not be opened (%v)", ErrNoLauncher, child.PID, err)
	}
	defer windows.CloseHandle(held)
	childCreated, err := creation.Of(held)
	if err != nil || !childCreated.Wall.Equal(child.StartTime) {
		return nil, fmt.Errorf("%w: pid %d is no longer the process created at %v", ErrNoLauncher, child.PID, child.StartTime)
	}
	ppid, err := snapshotParent(uint32(child.PID))
	if err != nil {
		return nil, err
	}
	if ppid == 0 || ppid == 4 {
		return nil, fmt.Errorf("%w: pid %d names the system as its parent", ErrNoLauncher, child.PID)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, ppid)
	if err != nil {
		return nil, fmt.Errorf("%w: parent pid %d could not be opened (%v)", ErrNoLauncher, ppid, err)
	}
	defer windows.CloseHandle(proc)
	// With the handle held the id cannot be reassigned. A process created
	// after the child holds a reused id; the child's launcher was created
	// before it.
	parentCreated, err := creation.Of(proc)
	started := parentCreated.Wall
	if err != nil {
		return nil, fmt.Errorf("%w: parent pid %d has no readable creation time (%v)", ErrNoLauncher, ppid, err)
	}
	if parentCreated.After(childCreated) {
		return nil, fmt.Errorf("%w: parent pid %d was created after pid %d; its id was reused", ErrNoLauncher, ppid, child.PID)
	}
	alive, err := windowsProcessAlive(proc)
	if err != nil || !alive {
		return nil, fmt.Errorf("%w: parent pid %d has exited", ErrNoLauncher, ppid)
	}
	return pinnedProcessPeer(proc, ppid, started, "launcher",
		"read from the access token of the process that started the peer, through a handle that cannot be a recycled pid",
		"this process's snapshot names the peer's parent; its handle is pinned, it was created before the peer and it still runs",
		"transport: the launcher holds no connection; it was found in this process's own process snapshot", opts)
}
