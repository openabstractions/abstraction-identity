package recordfile

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

// The wait between attempts doubles from firstWait up to lastWait.
const (
	firstWait = 5 * time.Millisecond
	lastWait  = 250 * time.Millisecond
)

// RetryHeld runs op until it succeeds or fails for a reason other than
// another process holding a file. On Windows a real-time scanner, an indexer
// or a reader without delete sharing can hold a file for a moment, and a
// rename, a replace or an exclusive open then fails with access denied or a
// sharing violation. Windows signals nothing when that holder closes the
// file, so each later attempt waits on a timer that doubles from 5 ms to
// 250 ms and ends early when ctx does. ctx carries the caller's deadline. A
// ctx that never ends gets one attempt, and its refusal returns at once. The
// first refusal writes one log line naming what. Other platforms run op
// once.
func RetryHeld(ctx context.Context, what string, op func() error) error {
	wait := firstWait
	for logged := false; ; logged = true {
		err := op()
		if err == nil || !heldByAnother(err) || ctx.Done() == nil {
			return err
		}
		if !logged {
			log.Printf("recordfile: %s is held by another reader; retrying until the caller's deadline: %v", what, err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		wait = min(2*wait, lastWait)
	}
}

// Replace puts the file at from in place of the record at to, retrying
// under RetryHeld while another process holds either file. On Windows a
// replace within one folder uses POSIX semantics: a reader that opened the
// old record with delete sharing, as Open does, keeps reading the old
// contents and never delays the replace.
func Replace(ctx context.Context, from, to string) error {
	return RetryHeld(ctx, to, func() error { return replace(from, to) })
}

// ReplaceTries is Replace for a caller that holds a lock others wait on:
// it gives up after t's attempts while another process holds either file.
func ReplaceTries(ctx context.Context, t Tries, from, to string) error {
	return RetryTries(ctx, t, func() error { return replace(from, to) })
}

// Tries bounds RetryTries for a caller whose published contract counts
// attempts, as CAS's does.
type Tries struct {
	// Max is the most attempts.
	Max int
	// Spin attempts run back to back. Each later attempt first waits Pause,
	// or less when ctx ends. A zero Pause never waits.
	Spin  int
	Pause time.Duration
	// Held reports the errors that earn another attempt. Nil retries
	// another process holding a file, as RetryHeld does.
	Held func(error) bool
}

// RetryTries runs op until it succeeds, fails with an error Held rejects,
// has run t.Max times or ctx ends. When ctx ends after a held refusal the
// error wraps ctx's error and that refusal. RetryTries writes no log line.
func RetryTries(ctx context.Context, t Tries, op func() error) error {
	held := t.Held
	if held == nil {
		held = heldByAnother
	}
	for tries := 1; ; tries++ {
		err := op()
		if err == nil || !held(err) || tries >= t.Max {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %w", ctx.Err(), err)
		}
		if tries < t.Spin || t.Pause <= 0 {
			continue
		}
		timer := time.NewTimer(t.Pause)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
