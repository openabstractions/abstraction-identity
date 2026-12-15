//go:build darwin || linux

package fileid

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// stubMountEntries replaces the mount table with entries and the root
// aliases with none, and forgets every proven mount.
func stubMountEntries(t *testing.T, entries ...mountEntry) {
	t.Helper()
	t.Cleanup(setMountEntryReaders(
		func() ([]mountEntry, error) { return entries, nil },
		func() ([]alias, error) { return nil, nil }))
}

// stubVolumeKey makes every statfs answer land on the mount keyed key().
func stubVolumeKey(t *testing.T, key func() string) {
	t.Helper()
	previous := volumeKey
	volumeKey = func(string, *unix.Statfs_t) (string, bool) { return key(), true }
	t.Cleanup(func() { volumeKey = previous })
}

// testContext ends with the test's own deadline, when it has one.
func testContext(t *testing.T) context.Context {
	ctx := context.Background()
	if d, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, d)
		t.Cleanup(cancel)
	}
	return ctx
}

// slowVolumeAnswer is how long the slow volume takes to answer, and
// callersTime the time its caller gives it, five times as long.
const (
	slowVolumeAnswer = 2 * time.Second
	callersTime      = 5 * slowVolumeAnswer
)

// A local volume that answers after 2 s is local for a caller who
// gives it 10 s: identity adds no time of its own.
func TestSlowLocalVolumeIsLocalWithinTheCallersTime(t *testing.T) {
	stubMountEntries(t, mountEntry{point: "/", key: "root"})
	stubVolumeKey(t, func() string { return "root" })
	stubStatfs(t, func(_ string, st *unix.Statfs_t) error {
		<-time.After(slowVolumeAnswer)
		markLocal(st)
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), callersTime)
	defer cancel()
	if err := LocalPathContext(ctx, "/home/u/model.bin"); err != nil {
		t.Fatalf("LocalPathContext on a slow local volume = %v", err)
	}
}

// A volume that never answers is not known yet: the call answers
// ErrLocalityUnknown, naming the path and the mount, and never ErrNotLocalPath.
func TestNoAnswerIsUnknownNeverNotLocal(t *testing.T) {
	stubMountEntries(t, mountEntry{point: "/", key: "root"}, mountEntry{point: "/mnt/slow", key: "slow"})
	stubVolumeKey(t, func() string { return "slow" })
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	stubStatfs(t, func(string, *unix.Statfs_t) error {
		entered <- struct{}{}
		<-release
		return nil
	})
	t.Cleanup(func() { close(release); waitProbesDrained() })
	ctx, cancel := context.WithCancel(testContext(t))
	go func() { <-entered; cancel() }()
	err := LocalPathContext(ctx, "/mnt/slow/model.bin")
	if !errors.Is(err, ErrLocalityUnknown) || errors.Is(err, ErrNotLocalPath) {
		t.Fatalf("LocalPathContext on a volume that never answers = %v, want ErrLocalityUnknown only", err)
	}
	var typed *LocalityUnknownError
	if !errors.As(err, &typed) || typed.Path != "/mnt/slow/model.bin" || typed.Mount != "/mnt/slow" {
		t.Fatalf("error = %#v, want the path and the mount named", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want the caller's context error inside", err)
	}
}

// On a mount proven local, a full set of stuck probes does not refuse
// a later path at once: it waits for a slot within its own time and is
// admitted.
func TestProvenMountIsNotRefusedAtOnce(t *testing.T) {
	stubMountEntries(t, mountEntry{point: "/", key: "root"})
	stubVolumeKey(t, func() string { return "root" })
	release := make(chan struct{})
	entered := make(chan struct{}, maxStuckVolumeProbes)
	stubStatfs(t, func(path string, st *unix.Statfs_t) error {
		if strings.HasPrefix(path, "/stuck") {
			entered <- struct{}{}
			<-release
		}
		markLocal(st)
		return nil
	})
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
		waitProbesDrained()
	})
	if err := LocalPath("/home/u/first.bin"); err != nil {
		t.Fatalf("LocalPath proving the mount = %v", err)
	}
	ctx, cancel := context.WithCancel(testContext(t))
	var wg sync.WaitGroup
	for range maxStuckVolumeProbes {
		wg.Add(1)
		go func() { defer wg.Done(); _ = LocalPathContext(ctx, "/stuck/m.bin") }()
	}
	for range maxStuckVolumeProbes {
		<-entered
	}
	cancel()
	wg.Wait()
	waiting := make(chan struct{}, 1)
	waitingForProbe = func(string) {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	t.Cleanup(func() { waitingForProbe = nil })
	var answer atomic.Value
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := LocalPathContext(testContext(t), "/home/u/second.bin"); err != nil {
			answer.Store(err)
		}
	}()
	<-waiting
	released = true
	close(release)
	<-done
	if err := answer.Load(); err != nil {
		t.Fatalf("a second path on a proven mount = %v, want admitted", err)
	}
}

// When the mount-table entry changes, the proof is forgotten and the
// next path is probed again.
func TestRemountForgetsTheProof(t *testing.T) {
	stubMountEntries(t, mountEntry{point: "/", key: "before"})
	var key atomic.Value
	key.Store("before")
	stubVolumeKey(t, func() string { return key.Load().(string) })
	var network atomic.Bool
	stubStatfs(t, func(_ string, st *unix.Statfs_t) error {
		if network.Load() {
			markNetwork(st)
		} else {
			markLocal(st)
		}
		return nil
	})
	if err := LocalPath("/srv/data/m.bin"); err != nil {
		t.Fatalf("LocalPath before the remount = %v", err)
	}
	if !provenMount("before") {
		t.Fatal("the local mount was not remembered")
	}
	mountTable.Lock()
	mountTable.readPoints = func() ([]mountEntry, error) { return []mountEntry{{point: "/", key: "after"}}, nil }
	mountTable.Unlock()
	forgetMountTable()
	key.Store("after")
	network.Store(true)
	if err := LocalPath("/srv/data/m.bin"); !errors.Is(err, ErrNotLocalPath) {
		t.Fatalf("LocalPath after the remount = %v, want the new volume asked and refused", err)
	}
	if provenMount("before") {
		t.Error("the proof outlived its mount-table entry")
	}
}

// A path on a remembered local mount that leads through a link to a network
// mount is refused: the lookup's own answer decides, and the memory admits
// nothing.
func TestLinkIntoANetworkMountOnARememberedMountIsRefused(t *testing.T) {
	stubMountEntries(t, mountEntry{point: "/", key: "root"})
	stubVolumeKey(t, func() string { return "root" })
	stubStatfs(t, func(path string, st *unix.Statfs_t) error {
		if strings.HasPrefix(path, "/home/u/share") {
			markNetwork(st)
		} else {
			markLocal(st)
		}
		return nil
	})
	if err := LocalPath("/home/u/model.bin"); err != nil {
		t.Fatalf("LocalPath proving the mount = %v", err)
	}
	if !provenMount("root") {
		t.Fatal("the local mount was not remembered")
	}
	if err := LocalPath("/home/u/share/model.bin"); !errors.Is(err, ErrNotLocalPath) {
		t.Fatalf("LocalPath through a link to a network mount = %v, want ErrNotLocalPath", err)
	}
}

// InsideRel on a volume that does not answer answers unknown and reads
// nothing more on that volume.
func TestInsideRelOnAVolumeThatDoesNotAnswerIsUnknown(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(TreatVolumeAsNotAnswering(dir))
	rel, inside, err := InsideRel(dir+"/new/a", dir+"/new")
	if inside || rel != "" || !errors.Is(err, ErrLocalityUnknown) {
		t.Fatalf("InsideRel on a volume that does not answer = %q, %v, %v; want unknown", rel, inside, err)
	}
}

// A context with no deadline gets the default call time.
func TestNoDeadlineGetsTheDefaultCallTime(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(TreatVolumeAsNotAnswering(dir))
	if err := LocalPathContext(context.Background(), dir); !errors.Is(err, ErrLocalityUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("LocalPathContext with no deadline on a volume that does not answer = %v", err)
	}
}
