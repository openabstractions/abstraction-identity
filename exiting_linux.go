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

// readStat reads one thread's stat file; tests replace it.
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
// again. A thread that vanishes during the reads counts as exited. A thread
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
		if flags&pfExiting == 0 {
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

// exitingPeer is asked after a recheck could not read the pinned process's
// image while its pidfd read alive. It reports true when every thread has
// begun to exit and the pidfd, checked after the flags, still names the pinned
// process: the flags were that process's. Any failed read reports false, and
// the caller keeps its ErrNoBinding.
func exitingPeer(pid int, alive func() (bool, error)) bool {
	exiting, err := processExiting(pid)
	if err != nil || !exiting {
		return false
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
