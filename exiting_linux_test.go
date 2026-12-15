package identity

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeThreads writes a stand-in /proc/<pid>/task tree with one stat file per
// thread and the given flags, and points procRoot at it for the test.
func fakeThreads(t *testing.T, pid int, flags map[string]uint64) string {
	t.Helper()
	root := t.TempDir()
	for tid, f := range flags {
		dir := filepath.Join(root, itoa(pid), "task", tid)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		// The command name holds a space and a close-paren, as a real one may.
		stat := threadStatLine(tid, f, 500)
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600); err != nil {
			t.Fatal(err)
		}
		writeSigPnd(t, filepath.Join(dir, "status"), 0)
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	return filepath.Join(root, itoa(pid), "task")
}

// threadStatLine is a stat line whose command name holds a space and a
// close-paren, as a real one may, with flags and start time in place.
func threadStatLine(tid string, flags uint64, start int) string {
	return fmt.Sprintf("%s (closer) x) S 1 %s %s 0 -1 %d 0 0 0 0 0 0 0 0 20 0 2 0 %d 0 0\n", tid, tid, tid, flags, start)
}

// writeSigPnd writes a thread status file whose own pending mask is mask.
func writeSigPnd(t *testing.T, name string, mask uint64) {
	t.Helper()
	status := fmt.Sprintf("Name:\tcloser\nState:\tR (running)\nShdPnd:\t0000000000000000\nSigPnd:\t%016x\nSigBlk:\t0000000000000000\n", mask)
	if err := os.WriteFile(name, []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRecheckGroupExitWithKillPendingIsGone builds the state exit_group leaves
// for a moment: the leader carries PF_EXITING and has released the memory, and
// the other thread has SIGKILL pending without PF_EXITING yet. That process is
// exiting. The same thread with another signal pending still runs.
func TestRecheckGroupExitWithKillPendingIsGone(t *testing.T) {
	tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x40})
	status := filepath.Join(tasks, "4243", "status")
	writeSigPnd(t, status, 1<<(unix.SIGTERM-1))
	var order []string
	if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a thread with only SIGTERM pending was taken for exiting")
	}
	writeSigPnd(t, status, 1<<(unix.SIGKILL-1)|1<<(unix.SIGTERM-1))
	if !exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a thread with SIGKILL pending kept the process from being taken for exiting")
	}
	if err := os.WriteFile(status, []byte("Name:\tcloser\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a status without SigPnd was taken for exiting")
	}
}

// TestRecheckGroupExitBetweenKillAndExitingIsGone builds the moment a thread
// of a group exit has taken SIGKILL off its pending mask and has not yet set
// PF_EXITING: the first read of the flags shows it with neither, the next shows
// PF_EXITING. That process is exiting.
func TestRecheckGroupExitBetweenKillAndExitingIsGone(t *testing.T) {
	tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x40})
	reads := 0
	hookFlagsRead(t, func() {
		reads++
		if reads > 1 {
			return
		}
		if err := os.WriteFile(filepath.Join(tasks, "4243", "stat"), []byte(threadStatLine("4243", 0x44, 500)), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	var order []string
	if !exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a thread between its SIGKILL and PF_EXITING kept the process from being taken for exiting")
	}
	if reads != 2 {
		t.Fatalf("the flags were read %d times; want 2", reads)
	}
}

// TestKillPendingReadsTheKernelsStatus: this running thread's own status file
// parses and holds no SIGKILL.
func TestKillPendingReadsTheKernelsStatus(t *testing.T) {
	tid := itoa(unix.Gettid())
	killed, err := killPending("/proc/self/task/" + tid + "/status")
	if err != nil || killed {
		t.Fatalf("killPending of a running thread = %v, %v", killed, err)
	}
}

func aliveAfter(order *[]string, live bool, err error) func() (bool, error) {
	return func() (bool, error) {
		*order = append(*order, "pidfd")
		return live, err
	}
}

// TestRecheckExitingPeerIsGone: every thread carries PF_EXITING, the image is
// gone and the pidfd reads alive after the flags. The answer is a plain
// ErrPeerGone, never ErrPeerPending.
func TestRecheckExitingPeerIsGone(t *testing.T) {
	fakeThreads(t, 4242, map[string]uint64{"4242": 0x404044, "4243": 0x4})
	var order []string
	if !exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a process whose every thread is exiting was not taken for exiting")
	}
	err := peerExited(4242, "127.0.0.1:50000")
	if !errors.Is(err, ErrPeerGone) || errors.Is(err, ErrPeerPending) || errors.Is(err, ErrNoBinding) || errors.Is(err, ErrPeerMoved) {
		t.Fatalf("the exiting answer is %v; want a plain ErrPeerGone", err)
	}
}

// TestRecheckLeaderExitedThreadsRunIsNoBinding: a leader that called
// pthread_exit while another thread runs still runs.
func TestRecheckLeaderExitedThreadsRunIsNoBinding(t *testing.T) {
	fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x40})
	var order []string
	if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a process with a running thread was taken for exiting")
	}
}

// TestRecheckFlagsUnreadableIsNoBinding: flags that cannot be read, or a
// thread that appears between the two task lists, keep today's refusal.
func TestRecheckFlagsUnreadableIsNoBinding(t *testing.T) {
	t.Run("no task list", func(t *testing.T) {
		fakeThreads(t, 4242, nil)
		var order []string
		if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
			t.Fatal("a process whose task list could not be read was taken for exiting")
		}
	})
	t.Run("malformed stat", func(t *testing.T) {
		tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4})
		if err := os.WriteFile(filepath.Join(tasks, "4242", "stat"), []byte("4242 no paren"), 0o600); err != nil {
			t.Fatal(err)
		}
		var order []string
		if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
			t.Fatal("a process whose flags could not be read was taken for exiting")
		}
	})
	t.Run("a thread appears between the lists", func(t *testing.T) {
		tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4})
		hookFlagsRead(t, func() {
			if err := os.Mkdir(filepath.Join(tasks, "4250"), 0o700); err != nil {
				t.Fatal(err)
			}
		})
		var order []string
		if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
			t.Fatal("a process was taken for exiting with a thread the flags read did not cover")
		}
	})
	t.Run("a number reused by a new thread", func(t *testing.T) {
		tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x4})
		hookFlagsRead(t, func() {
			// 4243 exits and its number goes to a new, running thread.
			line := threadStatLine("4243", 0x40, 900)
			if err := os.WriteFile(filepath.Join(tasks, "4243", "stat"), []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		var order []string
		if exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
			t.Fatal("a new thread under a reused number was taken for an exiting one")
		}
	})
	t.Run("a vanished thread counts as exited", func(t *testing.T) {
		tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x4})
		if err := os.Remove(filepath.Join(tasks, "4243", "stat")); err != nil {
			t.Fatal(err)
		}
		var order []string
		if !exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
			t.Fatal("a thread whose stat vanished kept the process from being taken for exiting")
		}
	})
	t.Run("a vanished thread that reads again is a reused number", func(t *testing.T) {
		tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x4})
		stat := filepath.Join(tasks, "4243", "stat")
		if err := os.Remove(stat); err != nil {
			t.Fatal(err)
		}
		hookFlagsRead(t, func() {
			// 4243's number goes to a new thread, even one with the same
			// start time: the first pass never read it.
			if err := os.WriteFile(stat, []byte(threadStatLine("4243", 0x4, 500)), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		exiting, err := processExiting(4242)
		if err == nil || !strings.Contains(err.Error(), "reused number") {
			t.Fatalf("processExiting = %v, %v; want the reused number error", exiting, err)
		}
	})
}

// TestRecheckPidfdAfterFlags: the pidfd is read after the flags, and a pidfd
// that no longer names the pinned process, or cannot be read, keeps the
// refusal: the flags may have been another process's.
func TestRecheckPidfdAfterFlags(t *testing.T) {
	fakeThreads(t, 4242, map[string]uint64{"4242": 0x4})
	var order []string
	hookFlagsRead(t, func() { order = append(order, "flags") })
	if !exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("an exiting process with a live pidfd was not taken for exiting")
	}
	if fmt.Sprint(order) != "[flags pidfd]" {
		t.Fatalf("the reads ran as %v; want the pidfd after the flags", order)
	}
	for name, check := range map[string]func() (bool, error){
		"reaped":     aliveAfter(&order, false, nil),
		"unreadable": aliveAfter(&order, false, errors.New("fdinfo: no such file")),
	} {
		if exitingPeer(4242, check, func() {}) {
			t.Fatalf("%s pidfd: the exiting answer was given", name)
		}
	}
}

func hookFlagsRead(t *testing.T, f func()) {
	old := flagsRead
	flagsRead = f
	t.Cleanup(func() { flagsRead = old })
}

// TestRecheckThreadGoneDuringItsReadCountsAsExited: a thread that finishes
// exiting between the open and the read of its stat file answers ESRCH. The
// process is exiting, as when the file is already missing.
func TestRecheckThreadGoneDuringItsReadCountsAsExited(t *testing.T) {
	tasks := fakeThreads(t, 4242, map[string]uint64{"4242": 0x4, "4243": 0x40})
	gone := filepath.Join(tasks, "4243", "stat")
	t.Cleanup(func() { readStat = os.ReadFile })
	readStat = func(name string) ([]byte, error) {
		if name == gone {
			return nil, &os.PathError{Op: "read", Path: name, Err: unix.ESRCH}
		}
		return os.ReadFile(name)
	}
	var order []string
	if !exitingPeer(4242, aliveAfter(&order, true, nil), func() {}) {
		t.Fatal("a thread that finished exiting during its read kept the process from being taken for exiting")
	}
}

// TestThreadGoneIsWhatLinuxAnswers: the stat file of a child, opened while
// the child runs and read after it was reaped.
func TestThreadGoneIsWhatLinuxAnswers(t *testing.T) {
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := itoa(child.Process.Pid)
	stat, err := os.Open("/proc/" + pid + "/task/" + pid + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer stat.Close()
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait() // killed on purpose
	if _, err := io.ReadAll(stat); !threadGone(err) {
		t.Fatalf("the stat of a reaped thread answered %v; want an error threadGone takes for its exit", err)
	}
}
