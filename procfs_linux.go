//go:build linux

package identity

// Everything this package reads out of /proc, and the reasons each read is
// worth what it is worth.
//
// The rule the rest of the file obeys: /proc is addressed by number. A read
// from /proc/<pid>/... is a question about whoever holds that number at the
// instant of the read. A pid belongs to its process until the process is
// reaped, and is then free for another; a pidfd keeps naming the reaped
// process. A read is about the peer when a check through the peer's pidfd
// after it finds the process not yet reaped.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// pidfdAlive reports whether the pidfd the kernel handed out for this
// connection still names a running process, and that it is the pid SO_PEERCRED
// reported.
//
// /proc/self/fdinfo/<pidfd> carries a Pid line maintained by the kernel: the
// pid the fd refers to, or a non-positive value once the process has been
// reaped. Callers read /proc between two of these checks: a true answer after
// the reads proves the process had not been reaped, and its number not freed,
// before them.
//
// A disagreement between that line and SO_PEERCRED is not a weak answer, it is
// an impossible one, and it is returned as an error rather than resolved in
// either direction.
func pidfdAlive(pidfd, want int) (bool, error) {
	name := "/proc/self/fdinfo/" + itoa(pidfd)
	b, err := os.ReadFile(name)
	if err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	got, ok := fieldInt(string(b), "Pid:")
	if !ok {
		return false, fmt.Errorf("%s: %w", name, errNoPidfdInfo)
	}
	if got <= 0 {
		return false, nil // exited and reaped; the number is free and may name another process
	}
	if got != want {
		return false, fmt.Errorf("the pidfd for this connection names pid %d but SO_PEERCRED named pid %d", got, want)
	}
	// Kernels before 5.10 keep printing the number after the process is
	// reaped. Signal 0 through the pidfd answers ESRCH once the process is
	// reaped, and succeeds, or answers EPERM, while it or its zombie remains.
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	return true, nil
}

// pidfdExited reports whether the process a pidfd names has exited. The kernel
// makes a pidfd readable once its process has exited, before it is reaped.
func pidfdExited(pidfd int) (bool, error) {
	for {
		exited, err := pollPidfdExit(pidfd)
		if err != unix.EINTR {
			return exited, err
		}
	}
}

func pollPidfdExit(pidfd int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if err != nil {
		return false, err
	}
	if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
		return false, fmt.Errorf("could not poll the pinned process (events %#x)", fds[0].Revents)
	}
	return n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0, nil
}

var errNoPidfdInfo = errors.New("no Pid line: this is not a pidfd, or the kernel does not report one")

// processExe reads /proc/<pid>/exe. The second result is true when the kernel
// marked the target as deleted, which means the file the peer is executing is
// no longer reachable at the name being reported.
func processExe(pid int) (string, bool, error) {
	link, err := os.Readlink("/proc/" + itoa(pid) + "/exe")
	if err != nil {
		return "", false, err
	}
	if s, ok := strings.CutSuffix(link, " (deleted)"); ok {
		return s, true, nil
	}
	return link, false, nil
}

// processStartTime converts field 22 of /proc/<pid>/stat - the process start
// time, in clock ticks since boot - into a wall clock instant.
//
// /proc/stat's btime is a stable boot epoch shared by processes. Using it
// instead of sampling /proc/uptime gives the same process generation the same
// timestamp across separate bindings. btime has one-second precision and
// starttime is quantized to USER_HZ; callers retain startTimeSlop when
// comparing this timestamp with a connection's wall-clock time.
func processStartTime(pid int) (time.Time, error) {
	since, err := processStartSinceBoot(pid)
	if err != nil {
		return time.Time{}, err
	}
	boot, err := bootEpoch()
	if err != nil {
		return time.Time{}, err
	}
	return boot.Add(since), nil
}

// processStartSinceBoot is the start of pid on the boot clock: the starttime
// field of /proc/<pid>/stat, in USER_HZ ticks since boot, as a duration.
func processStartSinceBoot(pid int) (time.Duration, error) {
	stat, err := os.ReadFile("/proc/" + itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The second field is the executable name in parentheses and may
	// contain both spaces and close-parens, so the fields after it can only
	// be found from the last close-paren in the line.
	s := string(stat)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, errors.New("/proc/<pid>/stat is not in the expected form")
	}
	fields := strings.Fields(s[i+1:])
	// Field 3 (state) is the first one after the parenthesis, so field 22
	// is index 19 here.
	const starttimeIndex = 19
	if len(fields) <= starttimeIndex {
		return 0, errors.New("/proc/<pid>/stat has too few fields for a start time")
	}
	ticks, err := strconv.ParseInt(fields[starttimeIndex], 10, 64)
	if err != nil {
		return 0, err
	}
	hz := clockTicks()
	return time.Duration(ticks/hz)*time.Second + time.Duration((ticks%hz)*int64(time.Second)/hz), nil
}

// bootNow reads CLOCK_BOOTTIME, the clock /proc/<pid>/stat counts a start
// on.
var bootNow = func() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}

// sleptNow is how long the system has been suspended since boot: what
// CLOCK_BOOTTIME counts and CLOCK_MONOTONIC leaves out.
var sleptNow = func() (time.Duration, error) {
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return 0, err
	}
	now, err := bootNow()
	return now - time.Duration(mono.Nano()), err
}

// sleptAtStart is sleptNow when this program started, before it accepted any
// connection.
var sleptAtStart, sleptAtStartErr = sleptNow()

// startedAfterConnection reports whether pid started more than
// startTimeSlop after connectedAt. The order of a process's creation and its
// connection is read on a clock that does not jump: the connection's place on
// the boot clock is the boot clock now less the monotonic time since
// connectedAt, and the start is the starttime ticks. The monotonic clock
// stands still while the system sleeps, so after a sleep in this program's
// life the connection's place is known only to lie within the time slept. A
// start inside that span, a connectedAt without a monotonic reading, or an
// unreadable boot clock leaves the decision to the wall-clock start against
// connectedAt.
func startedAfterConnection(pid int, started, connectedAt time.Time) bool {
	if connectedAt.Round(0) != connectedAt {
		since, sErr := processStartSinceBoot(pid)
		now, nErr := bootNow()
		slept, dErr := sleptNow()
		if sErr == nil && nErr == nil && dErr == nil && sleptAtStartErr == nil {
			latest := now - time.Since(connectedAt)
			earliest := latest - max(slept-sleptAtStart, 0)
			if since > latest+startTimeSlop {
				return true
			}
			if since <= earliest+startTimeSlop {
				return false
			}
		}
	}
	return started.After(connectedAt.Add(startTimeSlop))
}

var bootEpoch = sync.OnceValues(func() (time.Time, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "btime" {
			continue
		}
		seconds, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("/proc/stat btime: %w", err)
		}
		return time.Unix(seconds, 0), nil
	}
	return time.Time{}, errors.New("/proc/stat has no btime")
})

// clockTicks is USER_HZ: the unit /proc/<pid>/stat counts in. It is 100 on
// every architecture this package is likely to run on, but it is an ABI
// constant rather than a law, and the auxiliary vector carries the real one.
var clockTicks = sync.OnceValue(func() int64 {
	const atClkTck = 17 // AT_CLKTCK, linux/auxvec.h
	if av, err := unix.Auxv(); err == nil {
		for _, kv := range av {
			if kv[0] == atClkTck && kv[1] > 0 {
				return int64(kv[1])
			}
		}
	}
	return 100
})

// sandboxPackage names the sandboxed application the peer belongs to, if any,
// and always explains itself.
//
// Read the second result before believing the first. Neither source is a
// statement by the kernel about what the peer *is*:
//
//   - Flatpak: /proc/<pid>/root/.flatpak-info is a file inside the peer's own
//     mount namespace. bubblewrap mounts it read-only and an ordinary sandboxed
//     app cannot rewrite it, which is why the desktop portals use it - but it
//     is still a file in a namespace the peer's own sandbox constructed, not a
//     kernel record, and a process able to build its own namespace can present
//     whatever it likes there.
//   - Snap: the cgroup path carries snap.<instance>.<app>. Under cgroup v2 with
//     systemd user delegation, a process running as that user can create
//     cgroups with names of its choosing and migrate itself into them.
//
// So this answers "what does the peer's sandbox say it is", which is useful
// for a log line and for telling two cooperating apps apart, and is not a
// defence against a hostile process running as the same user.
//
// One more edge, for completeness: a process in no namespace at all has
// /proc/<pid>/root pointing at /, so a file called /.flatpak-info on the host
// would make every peer look like a Flatpak app. Creating it needs root, which
// is a bigger problem than this function - but it is the reason the result is
// prefixed and reported with its provenance rather than as a bare id.
//
// whyNoSandbox, the answer SameView reads as this process's view, is given
// only when .flatpak-info is absent and the cgroup was read. A read that
// fails otherwise (the process gone, hidepid, EACCES) answers its own
// reason: missing evidence never reads as no sandbox.
func sandboxPackage(pid int) (string, string) {
	root := "/proc/" + itoa(pid)

	b, err := os.ReadFile(root + "/root/.flatpak-info")
	if err == nil {
		if app := iniValue(string(b), "Application", "name"); app != "" {
			return "flatpak:" + app,
				"read from .flatpak-info inside the peer's own mount namespace, which bubblewrap mounts read-only"
		}
		return "flatpak:", "the peer is in a Flatpak sandbox whose .flatpak-info names no application"
	}
	// An absent .flatpak-info is not an answer either way; the cgroup below
	// may still be one. A process gone also reads absent here, and its
	// cgroup read fails below.
	if !errors.Is(err, fs.ErrNotExist) {
		return "", "whether the peer is in a Flatpak sandbox could not be read: " + err.Error()
	}

	b, err = os.ReadFile(root + "/cgroup")
	if err != nil {
		return "", "the peer's cgroup could not be read: " + err.Error()
	}
	if id := snapFromCgroup(string(b)); id != "" {
		return "snap:" + id,
			"read from the peer's cgroup path, which snapd sets at launch"
	}
	if strings.Contains(string(b), "firejail") {
		return "firejail:",
			"the peer's cgroup names firejail, which does not carry an application id"
	}

	return "", whyNoSandbox
}

// snapFromCgroup finds snap.<instance>.<app> in a cgroup file and returns
// "<instance>.<app>".
func snapFromCgroup(s string) string {
	for _, line := range strings.Split(s, "\n") {
		i := strings.Index(line, "snap.")
		if i < 0 {
			continue
		}
		rest := line[i+len("snap."):]
		// snap.<instance>.<app>.<scope-or-service>.scope
		if j := strings.IndexAny(rest, "/"); j >= 0 {
			rest = rest[:j]
		}
		rest = strings.TrimSuffix(rest, ".scope")
		rest = strings.TrimSuffix(rest, ".service")
		parts := strings.Split(rest, ".")
		if len(parts) >= 2 {
			return parts[0] + "." + parts[1]
		}
	}
	return ""
}

// iniValue reads key from section out of a .desktop/.ini style file. It is
// deliberately small: .flatpak-info is generated by Flatpak, not by a user.
func iniValue(s, section, key string) string {
	in := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			in = line == "["+section+"]"
		case in:
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

// fieldInt reads "<label>\t<n>" out of a /proc text file.
func fieldInt(s, label string) (int, bool) {
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(line, label) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(line[len(label):]))
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
