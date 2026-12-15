//go:build darwin || linux

package fileid

import (
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A mount proven local that answers late, as a disk while the machine goes
// to sleep or wakes, is waited for by a caller whose context has no
// deadline, and the answer comes from the volume. A call that takes no
// context keeps the default budget as its bound.
// pastDefaultBudget is twice the default budget, read when it is asked: a call still waiting then
// waits past its default deadline, with a whole budget of margin.
func pastDefaultBudget() time.Duration { return 2 * defaultLocalityBudget }

func TestLocalPathContextWaitsForAProvenMountThatAnswersLate(t *testing.T) {
	dir := t.TempDir()
	if err := LocalPath(dir); err != nil {
		t.Fatalf("the test folder's volume: %v", err)
	}
	release := make(chan struct{})
	var once sync.Once
	answer := func() { once.Do(func() { close(release) }) }
	t.Cleanup(answer)
	stubStatfs(t, func(p string, st *unix.Statfs_t) error {
		<-release
		return unix.Statfs(p, st)
	})
	if err := LocalPath(dir); !errors.Is(err, ErrLocalityUnknown) {
		t.Fatalf("a call without a context past the default budget = %v, want ErrLocalityUnknown", err)
	}
	ctx := t.Context()
	done := make(chan error, 1)
	go func() { done <- LocalPathContext(ctx, dir) }()
	select {
	case err := <-done:
		t.Fatalf("answered before the volume did: %v", err)
	case <-time.After(pastDefaultBudget()):
	}
	answer()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("after the volume answered: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
