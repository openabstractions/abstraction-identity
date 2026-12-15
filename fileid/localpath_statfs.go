//go:build darwin || linux

package fileid

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// maxStuckVolumeProbes bounds the volume probes outstanding at once on one
// mount, counted from the start of each until it returns, so a dead mount
// holds at most that many threads. A call that finds a mount's probes all
// outstanding refuses at once when one of them has outlived its caller's
// deadline (the mount is not answering), and otherwise waits for a slot
// within its own deadline, so a burst on a healthy mount is probed in turn.
// Paths on other mounts are probed regardless.
const maxStuckVolumeProbes = 8

// localPath is LocalPath on macOS and Linux: localPathContext within the
// default call time.
func localPath(path string) error {
	ctx, cancel := defaultLocalityContext()
	defer cancel()
	return localPathContext(ctx, path)
}

// localPathContext is LocalPathContext on macOS and Linux: a path is local
// when the volume holding it, or holding its deepest existing folder, is a
// local file system (volumeAnswer: MNT_LOCAL on macOS, the file system type
// on Linux), or is a mount proven local before. A network volume and a
// volume that cannot be read are refused with a *NotLocalPathError; a volume
// that does not answer before ctx ends is a *LocalityUnknownError. statfs
// reads the volume by path lookup and opens nothing.
func localPathContext(ctx context.Context, path string) error {
	if path == "" {
		return errors.New("identity: empty path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return &NotLocalPathError{Path: path, Reason: err.Error()}
	}
	abs = filepath.Clean(abs)
	if markedNetwork(abs) {
		return &NotLocalPathError{Path: path, Reason: "a network volume"}
	}
	_, err = probeVolume(ctx, path, abs, func() error { return volumeLocal(abs) })
	return err
}

// probeVolume runs inspect within ctx and counts it against the mount abs's
// spelling lies on, from its start until it returns. inspect supplies the
// locality answer; an error from it is a *NotLocalPathError. When ctx ends
// first, or the mount's probes are all outstanding and one is stuck on a
// mount not proven local, it answers a *LocalityUnknownError. A worker owns
// its resources until inspect actually returns. started reports whether
// inspect ran.
func probeVolume(ctx context.Context, path, abs string, inspect func() error) (started bool, err error) {
	began := time.Now()
	mount, ok := mountOf(abs, ctx.Done())
	unknown := func() error {
		return &LocalityUnknownError{Path: path, Mount: mount.point, Waited: time.Since(began), Err: ctx.Err()}
	}
	if !ok {
		return false, unknown()
	}
	if markedNotAnswering(abs) {
		<-ctx.Done()
		return false, unknown()
	}
	p := startProbe(mount.point, provenMount(mount.key), ctx.Done())
	if p == nil {
		return false, unknown()
	}
	done := make(chan error, 1)
	go func() {
		err := inspect()
		endProbe(mount.point, p)
		done <- err
	}()
	answered := func(err error) (bool, error) {
		if err != nil {
			return true, &NotLocalPathError{Path: path, Reason: err.Error()}
		}
		return true, nil
	}
	select {
	case err := <-done:
		return answered(err)
	case <-ctx.Done():
	}
	// A mount proven local that is slow to answer, as a disk while the
	// machine goes to sleep or wakes, is waited for as long as a caller with
	// no deadline of its own waits. The answer still comes from the volume.
	if caller, ok := callerWithoutDeadline(ctx); ok && provenMount(mount.key) {
		select {
		case err := <-done:
			return answered(err)
		case <-caller.Done():
		}
	}
	markStuck(mount.point, p)
	return true, unknown()
}

var (
	fstatfsVolume  = unix.Fstatfs
	descriptorName = fdPath
	fstatatEntry   = unix.Fstatat
)

// descriptorChildStat bounds no-follow classification of a child mount or
// entry. Its duplicated parent stays owned by the worker after a timeout.
// Completed metadata errors retain their original missing/permission meaning.
func descriptorChildStat(fd int, name, hint string) (unix.Stat_t, error) {
	var st unix.Stat_t
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return st, err
	}
	abs, err := filepath.Abs(hint)
	if err != nil {
		unix.Close(duplicate)
		return st, err
	}
	var metadataErr error
	ctx, cancel := defaultLocalityContext()
	defer cancel()
	started, err := probeVolume(ctx, hint, abs, func() error {
		defer unix.Close(duplicate)
		metadataErr = fstatatEntry(duplicate, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		return nil
	})
	if !started {
		unix.Close(duplicate)
	}
	if err != nil {
		return unix.Stat_t{}, err
	}
	return st, metadataErr
}

// descriptorLocal observes the opened object, independent of the name used
// to reach it. The duplicated descriptor belongs to the bounded worker, so
// a timeout cannot close and recycle a descriptor a syscall still uses.
// The resolver walk bounds it by the default call time.
func descriptorLocal(fd int, hint string) (string, unix.Statfs_t, error) {
	ctx, cancel := defaultLocalityContext()
	defer cancel()
	return descriptorLocalContext(ctx, fd, hint)
}

// descriptorLocalContext is descriptorLocal within ctx. fstatfs is the first syscall on the descriptor
// after its duplicate.
func descriptorLocalContext(ctx context.Context, fd int, hint string) (string, unix.Statfs_t, error) {
	var st unix.Statfs_t
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return "", st, &NotLocalPathError{Path: hint, Reason: err.Error()}
	}
	abs, err := filepath.Abs(hint)
	if err != nil {
		unix.Close(duplicate)
		return "", st, &NotLocalPathError{Path: hint, Reason: err.Error()}
	}
	var observed string
	started, err := probeVolume(ctx, hint, abs, func() error {
		defer unix.Close(duplicate)
		if err := fstatfsVolume(duplicate, &st); err != nil {
			return err
		}
		var err error
		observed, err = descriptorName(duplicate)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(observed) {
			return fmt.Errorf("descriptor has no absolute observed path")
		}
		if markedNetwork(observed) {
			return errors.New("a network volume")
		}
		if err := descriptorVolumeAnswer(duplicate, &st); err != nil {
			return err
		}
		return validateDescriptorName(duplicate, observed)
	})
	if !started {
		unix.Close(duplicate)
	}
	if err != nil {
		return "", unix.Statfs_t{}, err
	}
	return observed, st, nil
}

// probe is one outstanding volume probe; stuck is set when its caller's
// deadline passed before it returned.
type probe struct{ stuck, done bool }

// mountProbes counts one mount's outstanding probes and those of them that
// are stuck. freed is closed when a probe returns, waking waiting callers.
type mountProbes struct {
	outstanding, stuck int
	freed              chan struct{}
}

var probes struct {
	sync.Mutex
	mounts map[string]*mountProbes
}

// startProbe counts a new probe against mount. When maxStuckVolumeProbes are
// outstanding there it answers nil at once if one of them is stuck and the
// mount is not proven local, and otherwise waits for one to return until
// deadline fires (nil).
func startProbe(mount string, proven bool, deadline <-chan struct{}) *probe {
	for {
		probes.Lock()
		if probes.mounts == nil {
			probes.mounts = map[string]*mountProbes{}
		}
		m := probes.mounts[mount]
		if m == nil {
			m = &mountProbes{}
			probes.mounts[mount] = m
		}
		if m.outstanding < maxStuckVolumeProbes {
			m.outstanding++
			probes.Unlock()
			return &probe{}
		}
		if m.stuck > 0 && !proven {
			probes.Unlock()
			return nil
		}
		if m.freed == nil {
			m.freed = make(chan struct{})
		}
		freed := m.freed
		probes.Unlock()
		if waitingForProbe != nil {
			waitingForProbe(mount)
		}
		select {
		case <-freed:
		case <-deadline:
			return nil
		}
	}
}

// endProbe uncounts p, which has returned, and wakes callers waiting for a
// slot on mount.
func endProbe(mount string, p *probe) {
	probes.Lock()
	defer probes.Unlock()
	m := probes.mounts[mount]
	p.done = true
	m.outstanding--
	if p.stuck {
		m.stuck--
	}
	if m.freed != nil {
		close(m.freed)
		m.freed = nil
	}
	if m.outstanding == 0 {
		delete(probes.mounts, mount)
	}
}

// markStuck records that p outlived its caller's deadline, unless it has
// returned meanwhile.
func markStuck(mount string, p *probe) {
	probes.Lock()
	defer probes.Unlock()
	if !p.done && !p.stuck {
		p.stuck = true
		probes.mounts[mount].stuck++
	}
}

// waitingForProbe, when set by a test, is called each time a caller waits for
// a probe slot on mount.
var waitingForProbe func(mount string)

// outstandingProbes is the number of probes not yet returned, on every mount.
func outstandingProbes() int {
	probes.Lock()
	defer probes.Unlock()
	n := 0
	for _, m := range probes.mounts {
		n += m.outstanding
	}
	return n
}

// mountTableTTL is how long a read of the mount table is reused for choosing
// a path's mount. A stale table only moves a probe between counters; the
// answer for the path still comes from statfs.
const mountTableTTL = time.Second

var (
	// statfsVolume reads a path's volume; tests replace it.
	statfsVolume       = unix.Statfs
	errVolumeUnreached = errors.New("no part of it could be read")
)

// alias says that a path at or below from is the same as the path at or below
// to: a macOS firmlink (/Users is /System/Volumes/Data/Users) or a symbolic
// link in the root folder (/home, /var).
type alias struct{ from, to string }

// mountEntry is one entry of the mount table: its mount point and its key,
// which changes when the entry is unmounted, remounted or replaced (on macOS
// mount point, f_fsid and file system type; on Linux the mount ID and
// device from /proc/self/mountinfo).
type mountEntry struct{ point, key string }

// mountTable is the last read of the mount table. loaded is set once a read
// has finished; refreshing is closed when the read in flight finishes; gen
// discards a read started before forgetMountTable. readPoints lists the
// mount points without touching any mounted volume (systemMountPoints), and
// readAliases the other spellings of paths below the root (systemRootAliases:
// macOS firmlinks and the root's symbolic links); tests replace both with
// setMountReaders.
var mountTable = struct {
	sync.Mutex
	loaded      bool
	read        time.Time
	entries     []mountEntry
	aliases     []alias
	refreshing  chan struct{}
	gen         int
	readPoints  func() ([]mountEntry, error)
	readAliases func() ([]alias, error)
}{readPoints: systemMountEntries, readAliases: systemRootAliases}

// mountOf names the mount whose mount point is the longest prefix of abs's
// spelling, both rewritten through the root aliases, from the mount table,
// with that entry's key. It reads
// the table, never the volumes. The table is read by one goroutine at a time,
// never under a caller's lock: a stale table is used while a fresh one is
// read in the background, and before the first read finishes a caller waits
// for it only until deadline (false). A path that reaches a mount through a
// symbolic link below the root folder, or on macOS through a spelling
// differing in case from the table's, is counted against the mount its
// spelling names. With no table, every path shares the counter "" and no
// mount is proven.
func mountOf(abs string, deadline <-chan struct{}) (mountEntry, bool) {
	mountTable.Lock()
	stale := !mountTable.loaded || time.Since(mountTable.read) > mountTableTTL
	if stale && mountTable.refreshing == nil {
		mountTable.refreshing = make(chan struct{})
		go refreshMountTable(mountTable.refreshing, mountTable.gen, mountTable.readPoints, mountTable.readAliases)
	}
	if !mountTable.loaded {
		refreshing := mountTable.refreshing
		mountTable.Unlock()
		select {
		case <-refreshing:
		case <-deadline:
			return mountEntry{}, false
		}
		mountTable.Lock()
	}
	entries, aliases := mountTable.entries, mountTable.aliases
	mountTable.Unlock()
	abs = unalias(abs, aliases)
	var best mountEntry
	found := false
	for _, m := range entries {
		if (!found || len(m.point) > len(best.point)) && spelledWithin(abs, m.point) {
			best, found = m, true
		}
	}
	return best, true
}

// refreshMountTable reads the mount table and the root aliases and stores
// them unless forgetMountTable ran meanwhile. A failed read stores an empty
// table, so every path shares one counter until the next read.
func refreshMountTable(done chan struct{}, gen int, readPoints func() ([]mountEntry, error), readAliases func() ([]alias, error)) {
	entries, err := readPoints()
	if err != nil {
		entries = nil
	}
	aliases, err := readAliases()
	if err != nil {
		aliases = nil
	}
	// Mount points are spelled through aliases too (/Volumes/share is
	// /System/Volumes/Data/Volumes/share), so both sides compare in one
	// spelling.
	entries = append([]mountEntry(nil), entries...)
	for i := range entries {
		entries[i].point = unalias(entries[i].point, aliases)
	}
	mountTable.Lock()
	if mountTable.gen == gen {
		mountTable.entries, mountTable.aliases = entries, aliases
		mountTable.read, mountTable.loaded = time.Now(), true
		keepProvenIn(entries)
	}
	if mountTable.refreshing == done {
		mountTable.refreshing = nil
	}
	mountTable.Unlock()
	close(done)
}

// unalias rewrites abs through the longest matching alias, again for the
// result, at most four times.
func unalias(abs string, aliases []alias) string {
	for range 4 {
		var best *alias
		for i := range aliases {
			if spelledWithin(abs, aliases[i].from) && (best == nil || len(aliases[i].from) > len(best.from)) {
				best = &aliases[i]
			}
		}
		if best == nil {
			return abs
		}
		abs = best.to + strings.TrimPrefix(abs, best.from)
	}
	return abs
}

// spelledWithin reports whether abs is folder or lies below it, by spelling.
func spelledWithin(abs, folder string) bool {
	return abs == folder || folder == "/" || strings.HasPrefix(abs, folder+"/")
}

// forgetMountTable makes the next mountOf read the table again and discards
// a read in flight.
func forgetMountTable() {
	mountTable.Lock()
	defer mountTable.Unlock()
	forgetMountTableLocked()
}

func forgetMountTableLocked() {
	mountTable.gen++
	mountTable.loaded = false
	mountTable.read = time.Time{}
	mountTable.entries, mountTable.aliases = nil, nil
	mountTable.refreshing = nil
}

// setMountReaders is for tests: it replaces the mount table's readers (nil
// keeps one) with a reader of mount points each keyed by itself, forgets the
// table, and returns a function restoring both.
func setMountReaders(points func() ([]string, error), aliases func() ([]alias, error)) (restore func()) {
	var entries func() ([]mountEntry, error)
	if points != nil {
		entries = func() ([]mountEntry, error) {
			list, err := points()
			out := make([]mountEntry, len(list))
			for i, p := range list {
				out[i] = mountEntry{point: p, key: p}
			}
			return out, err
		}
	}
	return setMountEntryReaders(entries, aliases)
}

// setMountEntryReaders is setMountReaders with a reader of keyed entries; it
// also forgets every proven mount.
func setMountEntryReaders(points func() ([]mountEntry, error), aliases func() ([]alias, error)) (restore func()) {
	forgetProvenMounts()
	mountTable.Lock()
	defer mountTable.Unlock()
	previousPoints, previousAliases := mountTable.readPoints, mountTable.readAliases
	if points != nil {
		mountTable.readPoints = points
	}
	if aliases != nil {
		mountTable.readAliases = aliases
	}
	forgetMountTableLocked()
	return func() {
		mountTable.Lock()
		defer mountTable.Unlock()
		mountTable.readPoints, mountTable.readAliases = previousPoints, previousAliases
		forgetMountTableLocked()
	}
}

var networkVolumes struct {
	sync.Mutex
	prefixes []string
}

// TreatVolumeAsNetwork is for tests, in this module and in its consumers:
// until restore is called, LocalPath refuses folder and every path below it
// as a network volume, as it refuses a volume without MNT_LOCAL on macOS and
// a network file system on Linux, so a test can show a refusal without
// mounting a share. It only ever refuses more.
func TreatVolumeAsNetwork(folder string) (restore func()) {
	abs, err := filepath.Abs(folder)
	if err != nil {
		return func() {}
	}
	abs = filepath.Clean(abs)
	networkVolumes.Lock()
	networkVolumes.prefixes = append(networkVolumes.prefixes, abs)
	networkVolumes.Unlock()
	return func() {
		networkVolumes.Lock()
		defer networkVolumes.Unlock()
		for i, p := range networkVolumes.prefixes {
			if p == abs {
				networkVolumes.prefixes = append(networkVolumes.prefixes[:i], networkVolumes.prefixes[i+1:]...)
				return
			}
		}
	}
}

var silentVolumes struct {
	sync.Mutex
	prefixes []string
}

// TreatVolumeAsNotAnswering is for tests, in this module and in its
// consumers: until restore is called, a volume probe for folder or any path
// below it waits for its caller's time to end and answers a
// *LocalityUnknownError, as a volume that never answers does. It never
// admits a path.
func TreatVolumeAsNotAnswering(folder string) (restore func()) {
	abs, err := filepath.Abs(folder)
	if err != nil {
		return func() {}
	}
	abs = filepath.Clean(abs)
	silentVolumes.Lock()
	silentVolumes.prefixes = append(silentVolumes.prefixes, abs)
	silentVolumes.Unlock()
	return func() {
		silentVolumes.Lock()
		defer silentVolumes.Unlock()
		for i, p := range silentVolumes.prefixes {
			if p == abs {
				silentVolumes.prefixes = append(silentVolumes.prefixes[:i], silentVolumes.prefixes[i+1:]...)
				return
			}
		}
	}
}

func markedNotAnswering(abs string) bool {
	silentVolumes.Lock()
	defer silentVolumes.Unlock()
	for _, p := range silentVolumes.prefixes {
		if abs == p || strings.HasPrefix(abs, p+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func markedNetwork(abs string) bool {
	networkVolumes.Lock()
	defer networkVolumes.Unlock()
	for _, p := range networkVolumes.prefixes {
		if abs == p || strings.HasPrefix(abs, p+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// volumeLocal walks up from abs to the first path statfs can read, following
// links, and volumeAnswer decides from that lookup's own answer. A local
// answer proves the mount the lookup landed on; the memory only lets later
// paths there wait for a probe slot, and never admits one.
func volumeLocal(abs string) error {
	for p := abs; ; p = filepath.Dir(p) {
		var st unix.Statfs_t
		err := statfsVolume(p, &st)
		if err == nil {
			if err := volumeAnswer(p, &st); err != nil {
				return err
			}
			if key, keyed := volumeKey(p, &st); keyed {
				proveMount(key, mountInstance(p))
			}
			return nil
		}
		if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
			return err
		}
		if filepath.Dir(p) == p {
			return errVolumeUnreached
		}
	}
}

// proven holds the keys of the mounts this process has proven local, each
// with the kernel's unique ID of the mount instance proven (0 where the
// kernel has none). A key leaves when its mount-table entry does.
var proven struct {
	sync.Mutex
	keys map[string]uint64
}

// provenMount reports whether the mount with key was proven local.
func provenMount(key string) bool {
	if key == "" {
		return false
	}
	proven.Lock()
	defer proven.Unlock()
	_, ok := proven.keys[key]
	return ok
}

// proveMount remembers key as local when the current mount table holds it,
// with instance, the unique ID of the mount proven; a later proof of another
// instance under the same key replaces it.
func proveMount(key string, instance uint64) {
	mountTable.Lock()
	present := false
	for _, m := range mountTable.entries {
		if m.key == key {
			present = true
			break
		}
	}
	mountTable.Unlock()
	if !present {
		return
	}
	proven.Lock()
	defer proven.Unlock()
	if proven.keys == nil {
		proven.keys = map[string]uint64{}
	}
	proven.keys[key] = instance
}

// keepProvenIn forgets every proven key that entries no longer hold.
func keepProvenIn(entries []mountEntry) {
	live := make(map[string]bool, len(entries))
	for _, m := range entries {
		live[m.key] = true
	}
	proven.Lock()
	defer proven.Unlock()
	for k := range proven.keys {
		if !live[k] {
			delete(proven.keys, k)
		}
	}
}

// forgetProvenMounts is for tests: it forgets every proven mount.
func forgetProvenMounts() {
	proven.Lock()
	defer proven.Unlock()
	proven.keys = nil
}
