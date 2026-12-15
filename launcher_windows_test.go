//go:build windows

package identity

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processPeer is a peer naming pid's process at its creation time, as a
// binding records it.
func processPeer(t *testing.T, pid int) *Peer {
	t.Helper()
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(proc)
	started, err := processStartTime(proc)
	if err != nil {
		t.Fatal(err)
	}
	return &Peer{Process: attr("process", Process{PID: pid, StartTime: started}, ProofKernel, "test")}
}

// The ping child appears on the first few 50 ms process snapshots. Keep the
// fixture's existing margin for scheduling and process creation on Windows.
const launcherChildDiscoveryBudget = 15 * time.Second

// childOf waits for a process whose recorded parent is ppid and whose image
// is named name.
func childOf(t *testing.T, ppid int, name string) int {
	t.Helper()
	for deadline := time.Now().Add(launcherChildDiscoveryBudget); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			t.Fatal(err)
		}
		entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
		found := 0
		for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
			if int(entry.ParentProcessID) == ppid && strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), name) {
				found = int(entry.ProcessID)
			}
		}
		windows.CloseHandle(snapshot)
		if found != 0 {
			return found
		}
	}
	t.Fatalf("no %s started by pid %d", name, ppid)
	return 0
}

// stopByPID ends a test's own child by its process id.
func stopByPID(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		p.Kill()
		p.Release()
	}
}

func systemProgram(t *testing.T, parts ...string) string {
	t.Helper()
	root := os.Getenv("SystemRoot")
	if root == "" {
		t.Skip("SystemRoot is unset")
	}
	return filepath.Join(append([]string{root}, parts...)...)
}

// The launcher is the process that started the peer, read from this
// process's own snapshot and pinned, with its path read through the handle.
func TestLauncherOfNamesTheProcessThatStartedThePeer(t *testing.T) {
	launcher, err := LauncherOf(processPeer(t, os.Getpid()), &Options{SkipCodeSignature: true})
	if err != nil {
		t.Fatal(err)
	}
	process, err := launcher.Process.AtLeast(ProofBound)
	if err != nil || process.PID != os.Getppid() {
		t.Fatal("launcher process", process, err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getppid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(proc)
	want, err := processImagePath(proc)
	if err != nil {
		t.Fatal(err)
	}
	if path, err := launcher.Path.AtLeast(ProofBound); err != nil || path != want {
		t.Fatal("launcher path", path, want, err)
	}
	if _, err := SubjectOf(launcher, Launcher); err != nil {
		t.Fatal("launcher subject", err)
	}
}

// A peer started by powershell.exe names powershell.exe as its
// launcher, a script host.
func TestLauncherOfAPowerShellChildIsPowerShell(t *testing.T) {
	powershell := systemProgram(t, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ping := systemProgram(t, "System32", "PING.EXE")
	cmd := exec.Command(powershell, "-NoProfile", "-NonInteractive", "-Command", "& '"+ping+"' -n 30 127.0.0.1 | Out-Null")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopByPID(cmd.Process.Pid); cmd.Wait() })
	child := childOf(t, cmd.Process.Pid, "PING.EXE")
	t.Cleanup(func() { stopByPID(child) })
	launcher, err := LauncherOf(processPeer(t, child), nil)
	if err != nil {
		t.Fatal(err)
	}
	path, err := launcher.Path.AtLeast(ProofBound)
	if err != nil || !strings.EqualFold(path, powershell) {
		t.Fatal("launcher path", path, err)
	}
	code, _ := launcher.Code.Get()
	if !ScriptHostProgram(path, code) {
		t.Fatal("powershell.exe is no script host", code)
	}
}

// A peer whose launcher has exited has no launcher, even while the
// snapshot still records the parent's id.
func TestLauncherOfRefusesAnExitedParent(t *testing.T) {
	powershell := systemProgram(t, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ping := systemProgram(t, "System32", "PING.EXE")
	cmd := exec.Command(powershell, "-NoProfile", "-NonInteractive", "-Command",
		"Start-Process -FilePath '"+ping+"' -ArgumentList '-n 30 127.0.0.1' -WindowStyle Hidden; Start-Sleep -Milliseconds 500")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	parent := cmd.Process.Pid
	child := childOf(t, parent, "PING.EXE")
	t.Cleanup(func() { stopByPID(child) })
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := LauncherOf(processPeer(t, child), nil); !errors.Is(err, ErrNoLauncher) {
		t.Fatal("an exited launcher was named", err)
	}
}

// A recorded parent id that names a process created after the peer
// is a reused id, never the launcher.
func TestLauncherOfRefusesAReusedParentID(t *testing.T) {
	later := exec.Command(systemProgram(t, "System32", "PING.EXE"), "-n", "30", "127.0.0.1")
	if err := later.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopByPID(later.Process.Pid); later.Wait() })
	self := processPeer(t, os.Getpid())
	saved := snapshotParent
	snapshotParent = func(uint32) (uint32, error) { return uint32(later.Process.Pid), nil }
	t.Cleanup(func() { snapshotParent = saved })
	if _, err := LauncherOf(self, nil); !errors.Is(err, ErrNoLauncher) {
		t.Fatal("a later process was named the launcher", err)
	}
}

// A walk reads a launcher's own launcher only while that process is still
// the one created at the time its description names: a process that took
// the id of one that exited is not read.
func TestLauncherOfRefusesAChildThatIsNoLongerTheDescribedProcess(t *testing.T) {
	self := processPeer(t, os.Getpid())
	proc, err := self.Process.AtLeast(ProofBound)
	if err != nil {
		t.Fatal(err)
	}
	stale := *self
	proc.StartTime = proc.StartTime.Add(-time.Second)
	stale.Process = attr("process", proc, ProofKernel, "a description of a process that has since exited")
	if _, err := LauncherOf(&stale, nil); !errors.Is(err, ErrNoLauncher) {
		t.Fatal("the parent of a reused id was read", err)
	}
	if _, err := LauncherOf(self, nil); err != nil {
		t.Fatal("the described process's launcher was refused", err)
	}
}
