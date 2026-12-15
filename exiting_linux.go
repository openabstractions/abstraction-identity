package identity

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// pfExiting is the kernel's PF_EXITING task flag: do_exit sets it on a thread
// before it releases the memory, closes the files or signals the pidfd, and
// never clears it.
const pfExiting = 0x4

// procRoot is where the thread flags are read; tests point it at a stand-in.
var procRoot = "/proc"

// readStat reads one thread's stat or status file; tests replace it.
var readStat = os.ReadFile

// threadGone reports that a stat read found its thread gone. The file is
// missing when the thread finished exiting before the open, and the read
// answers ESRCH when it finished between the open and the read.
func threadGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)
}

// flagsRead runs after the thread flags are read and before the task list is
// read again; tests use it to place a thread or to record the order.
var flagsRead = func() {}

// exitedBeforeCheck is the log line of a recheck answered ErrPeerGone for a
// caller that was exiting.
const exitedBeforeCheck = "identity: the caller exited before its request was checked; nothing was done"

// processExiting reports whether every thread of pid has begun to exit. It reads the task list, then each thread's
// flags (the ninth field of /proc/<pid>/task/<tid>/stat), then the task list
// again. A thread without PF_EXITING that has SIGKILL pending counts as
// exiting: exit_group and a fatal signal queue SIGKILL on every other thread
// before the first one releases the memory, and SIGKILL cannot be blocked or
// caught. A thread that vanishes during the reads counts as exited. A thread
// that appears in the second list, or holds a listed number with another start
// time, was not looked at, and the answer is an error, as is any read that
// fails.
func processExiting(pid int) (bool, error) {
	tasks := procRoot + "/" + itoa(pid) + "/task"
	before, err := taskIDs(tasks)
	if err != nil {
		return false, err
	}
	if len(before) == 0 {
		return false, fmt.Errorf("%s lists no thread", tasks)
	}
	exiting := true
	// Each thread's start time is kept: a tid freed during the reads and
	// given to a new thread of the process carries another start time.
	started := make(map[string]string, len(before))
	for _, tid := range before {
		flags, start, err := threadStat(tasks + "/" + tid + "/stat")
		if threadGone(err) {
			started[tid] = "" // the thread finished exiting during the reads
			continue
		}
		if err != nil {
			return false, err
		}
		started[tid] = start
		if flags&pfExiting != 0 {
			continue
		}
		killed, err := killPending(tasks + "/" + tid + "/status")
		if threadGone(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !killed {
			exiting = false
		}
	}
	flagsRead()
	after, err := taskIDs(tasks)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, tid := range after {
		start, read := started[tid]
		if !read {
			return false, fmt.Errorf("thread %s of pid %d appeared while the thread flags were read", tid, pid)
		}
		_, again, err := threadStat(tasks + "/" + tid + "/stat")
		if threadGone(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		// A thread that had vanished and reads again is a new thread under
		// its number.
		if start == "" || again != start {
			return false, fmt.Errorf("thread %s of pid %d is a new thread under a reused number", tid, pid)
		}
	}
	return exiting, nil
}

// sigkillBit is SIGKILL's bit in the pending masks of /proc status files.
const sigkillBit = 1 << (unix.SIGKILL - 1)

// killPending reports whether the thread's own pending mask (the SigPnd line
// of /proc/<pid>/task/<tid>/status) holds SIGKILL.
func killPending(name string) (bool, error) {
	status, err := readStat(name)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		mask, ok := strings.CutPrefix(line, "SigPnd:")
		if !ok {
			continue
		}
		bits, err := strconv.ParseUint(strings.TrimSpace(mask), 16, 64)
		if err != nil {
			return false, fmt.Errorf("%s: SigPnd is not a mask: %w", name, err)
		}
		return bits&sigkillBit != 0, nil
	}
	return false, fmt.Errorf("%s has no SigPnd line", name)
}

func taskIDs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.Name())
	}
	return ids, nil
}

// threadStat reads the flags field (the ninth) and the start time (the 22nd)
// of a /proc stat file. The command name in parentheses may hold spaces and
// close-parens, so the fields are counted from the last close-paren: state is
// the first after it.
func threadStat(name string) (uint64, string, error) {
	stat, err := readStat(name)
	if err != nil {
		return 0, "", err
	}
	s := string(stat)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, "", fmt.Errorf("%s is not in the expected form", name)
	}
	fields := strings.Fields(s[i+1:])
	const flagsIndex, startIndex = 6, 19
	if len(fields) <= startIndex {
		return 0, "", fmt.Errorf("%s has too few fields for the flags and the start time", name)
	}
	flags, err := strconv.ParseUint(fields[flagsIndex], 10, 64)
	return flags, fields[startIndex], err
}

// exitingAttempts bounds the reads of the thread flags exitingPeer makes for a
// process that has a thread with neither PF_EXITING nor SIGKILL pending.
const exitingAttempts = 10

// exitingPeer is asked after a recheck could not read the pinned process's
// image while its pidfd read alive. It reports true when every thread has
// begun to exit and the pidfd, checked after the flags, still names the pinned
// process: the flags were that process's. Any failed read reports false, and
// the caller keeps its ErrNoBinding.
//
// A thread of a group exit takes its SIGKILL off the pending mask before it
// sets PF_EXITING, and for that moment it carries neither. The flags are read
// again after pause, up to exitingAttempts times, while a thread shows
// neither; a thread that keeps running keeps the answer false. A nil pause
// reads the flags once.
func exitingPeer(pid int, alive func() (bool, error), pause func()) bool {
	for attempt := 1; ; attempt++ {
		exiting, err := processExiting(pid)
		if err != nil {
			return false
		}
		if exiting {
			break
		}
		if pause == nil || attempt == exitingAttempts {
			return false
		}
		pause()
	}
	live, err := alive()
	return err == nil && live
}

// peerExited is the answer for an exiting peer: a plain ErrPeerGone, never
// ErrPeerPending, and one log line.
func peerExited(pid int, client string) error {
	slog.Info(exitedBeforeCheck, "pid", pid, "client", client)
	return fmt.Errorf("%w: pid %d is exiting: every thread has begun to exit and its image is gone", ErrPeerGone, pid)
}
