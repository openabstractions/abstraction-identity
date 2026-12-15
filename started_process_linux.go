//go:build linux

package identity

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// startedLinuxBinding pins a direct child the caller started, by a duplicate
// of the pidfd its clone returned. Every read of /proc by the child's number
// sits between two signal-0 checks through that pidfd and two reads of its
// start ticks, so the reads describe this process and no successor.
type startedLinuxBinding struct {
	pidfd int
	pid   int
	ticks uint64
}

// startedSnapshot is what one bracketed read of the child gives.
type startedSnapshot struct {
	ticks      uint64
	dev, ino   uint64
	path       string
	uid, gid   int
	namespaces ProcessNamespaces
	nsErr      error
}

func bindStartedProcess(process *os.Process) (binder, *Peer, error) {
	if process == nil || process.Pid <= 0 {
		return nil, nil, ErrNoBinding
	}
	pidfd, err := duplicateChildPidfd(process)
	if err != nil {
		return nil, nil, err
	}
	b := &startedLinuxBinding{pidfd: pidfd, pid: process.Pid}
	snap, err := b.read()
	if err != nil {
		_ = b.release()
		return nil, nil, err
	}
	b.ticks = snap.ticks
	generation := uint32(snap.ticks)
	if generation == 0 {
		generation = 1
	}
	note := "caller-owned child pinned by the pidfd from its clone; reads bracketed by that pidfd and its start ticks"
	peer := &Peer{Platform: "linux", ObservedAt: time.Now(), Notes: []string{note}}
	peer.User = attr("user", User{Kind: "posix", UID: snap.uid, GID: snap.gid}, ProofKernel, note)
	peer.Process = attr("process", Process{PID: b.pid, Generation: generation}, ProofBound, note)
	peer.Path = attr("path", snap.path, ProofBound, "/proc/<pid>/exe read under the child's pidfd")
	peer.Package = unknown[string]("package", "a started child does not authenticate a package")
	peer.Code = unknown[Code]("code", "the caller checks the file the child runs with RunsFile")
	if snap.nsErr == nil {
		ns := snap.namespaces
		peer.namespaces = &ns
	}
	return b, peer, nil
}

// signal0 answers ErrPeerGone once the pinned process is reaped.
func (b *startedLinuxBinding) signal0() error {
	err := unix.PidfdSendSignal(b.pidfd, 0, nil, 0)
	if errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("%w: pid %d has been reaped", ErrPeerGone, b.pid)
	}
	if err != nil {
		return fmt.Errorf("%w: signal 0 through the pidfd of pid %d: %v", ErrNoBinding, b.pid, err)
	}
	return nil
}

// read performs one bracketed read of the child: signal, stat, status, exe,
// signal, stat again.
func (b *startedLinuxBinding) read() (startedSnapshot, error) {
	var s startedSnapshot
	if err := b.signal0(); err != nil {
		return s, err
	}
	ticks, err := b.stat()
	if err != nil {
		return s, err
	}
	if b.ticks != 0 && ticks != b.ticks {
		return s, fmt.Errorf("%w: pid %d started at tick %d, not %d", ErrPeerMoved, b.pid, ticks, b.ticks)
	}
	if s.uid, s.gid, err = b.credentials(); err != nil {
		return s, err
	}
	var st unix.Stat_t
	exe := "/proc/" + strconv.Itoa(b.pid) + "/exe"
	if err := unix.Stat(exe, &st); err != nil {
		if gone := b.signal0(); gone != nil {
			return s, gone
		}
		// A user process loses its exe link as it exits, before it is a
		// zombie: the process ended during the read.
		if errors.Is(err, unix.ENOENT) {
			return s, fmt.Errorf("%w: pid %d is exiting", ErrPeerGone, b.pid)
		}
		return s, fmt.Errorf("%w: stat %s: %v", ErrNotProven, exe, err)
	}
	s.dev, s.ino = uint64(st.Dev), uint64(st.Ino)
	s.path, _, _ = processExe(b.pid)
	s.namespaces, s.nsErr = readProcessNamespaces(b.pid)
	if err := b.signal0(); err != nil {
		return s, err
	}
	again, err := b.stat()
	if err != nil {
		return s, err
	}
	if again != ticks {
		return s, fmt.Errorf("%w: pid %d changed its start ticks during the read", ErrPeerMoved, b.pid)
	}
	s.ticks = ticks
	return s, nil
}

// stat reads /proc/<pid>/stat: the process runs, its parent is the caller,
// and its start ticks.
func (b *startedLinuxBinding) stat() (uint64, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(b.pid) + "/stat")
	if err != nil {
		if gone := b.signal0(); gone != nil {
			return 0, gone
		}
		return 0, fmt.Errorf("%w: /proc/%d/stat: %v", ErrNotProven, b.pid, err)
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return 0, fmt.Errorf("%w: /proc/%d/stat has no command name", ErrNotProven, b.pid)
	}
	fields := bytes.Fields(data[end+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("%w: /proc/%d/stat is short", ErrNotProven, b.pid)
	}
	if string(fields[0]) == "Z" || string(fields[0]) == "X" {
		return 0, fmt.Errorf("%w: pid %d has exited", ErrPeerGone, b.pid)
	}
	ppid, err := strconv.Atoi(string(fields[1]))
	if err != nil || ppid != os.Getpid() {
		return 0, fmt.Errorf("%w: pid %d is not a child of this process (parent %s)", ErrNotProven, b.pid, fields[1])
	}
	ticks, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: /proc/%d/stat start ticks: %v", ErrNotProven, b.pid, err)
	}
	return ticks, nil
}

// credentials requires the child's real, effective, saved and filesystem uid
// and gid to equal this process's, and its effective capabilities to hold
// none this process lacks.
func (b *startedLinuxBinding) credentials() (int, int, error) {
	child, err := readStatus("/proc/" + strconv.Itoa(b.pid) + "/status")
	if err != nil {
		if gone := b.signal0(); gone != nil {
			return 0, 0, gone
		}
		return 0, 0, fmt.Errorf("%w: /proc/%d/status: %v", ErrNotProven, b.pid, err)
	}
	self, err := readStatus("/proc/self/status")
	if err != nil {
		return 0, 0, fmt.Errorf("%w: /proc/self/status: %v", ErrNotProven, err)
	}
	if child.uid != self.uid || child.gid != self.gid {
		return 0, 0, fmt.Errorf("%w: pid %d runs as uid %v gid %v, this process as uid %v gid %v", ErrNotProven, b.pid, child.uid, child.gid, self.uid, self.gid)
	}
	if child.capEff&^self.capEff != 0 {
		return 0, 0, fmt.Errorf("%w: pid %d holds capabilities %#x this process lacks", ErrNotProven, b.pid, child.capEff&^self.capEff)
	}
	return child.uid[1], child.gid[1], nil
}

type procStatus struct {
	uid, gid [4]int
	capEff   uint64
}

func readStatus(name string) (procStatus, error) {
	var s procStatus
	data, err := os.ReadFile(name)
	if err != nil {
		return s, err
	}
	seen := 0
	for _, line := range strings.Split(string(data), "\n") {
		label, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch label {
		case "Uid", "Gid":
			f := strings.Fields(value)
			if len(f) != 4 {
				return s, fmt.Errorf("%s: %s line has %d fields", name, label, len(f))
			}
			target := &s.uid
			if label == "Gid" {
				target = &s.gid
			}
			for i := range f {
				if target[i], err = strconv.Atoi(f[i]); err != nil {
					return s, fmt.Errorf("%s: %s line: %w", name, label, err)
				}
			}
			seen++
		case "CapEff":
			if s.capEff, err = strconv.ParseUint(strings.TrimSpace(value), 16, 64); err != nil {
				return s, fmt.Errorf("%s: CapEff line: %w", name, err)
			}
			seen++
		}
	}
	if seen != 3 {
		return s, fmt.Errorf("%s: missing Uid, Gid or CapEff", name)
	}
	return s, nil
}

func (b *startedLinuxBinding) runsFile(file *os.File) error {
	if file == nil {
		return fmt.Errorf("%w: no file to compare", ErrNotProven)
	}
	var want unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &want); err != nil {
		return fmt.Errorf("%w: fstat %s: %v", ErrNotProven, file.Name(), err)
	}
	snap, err := b.read()
	if err != nil {
		return err
	}
	if snap.dev != uint64(want.Dev) || snap.ino != uint64(want.Ino) {
		return fmt.Errorf("%w: pid %d runs %s, not the held %s", ErrNotProven, b.pid, strconvQuote(snap.path), strconvQuote(file.Name()))
	}
	return nil
}

// recheck keeps the historical capture once the child has ended; while it
// runs, its start ticks still name the bound process.
func (b *startedLinuxBinding) recheck() error {
	_, err := b.read()
	if errors.Is(err, ErrPeerGone) {
		return nil
	}
	return err
}

func (b *startedLinuxBinding) alive() (bool, error) {
	if b.pidfd < 0 {
		return false, ErrNoBinding
	}
	if err := b.signal0(); err != nil {
		if errors.Is(err, ErrPeerGone) {
			return false, nil
		}
		return false, err
	}
	exited, err := pidfdExited(b.pidfd)
	return !exited && err == nil, err
}

func (b *startedLinuxBinding) release() error {
	if b.pidfd < 0 {
		return nil
	}
	err := unix.Close(b.pidfd)
	b.pidfd = -1
	return err
}
