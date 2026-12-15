// Package clock reads the wall time through the monotonic clock, so a
// correction of the computer's clock moves no deadline, ends no wait and
// gives no negative duration.
package clock

import (
	"sync"
	"time"
)

// Reanchor is the largest gap between the wall clock and the steadied time
// that the steadied time absorbs. A larger gap, such as a suspend on a
// system whose monotonic clock stops during sleep or a correction of
// minutes, moves the steadied time to the wall clock.
const Reanchor = 30 * time.Second

// Clock steadies the readings of one wall-clock source.
type Clock struct {
	wall       func() time.Time
	mu         sync.Mutex
	anchored   bool
	anchorWall time.Time
	anchorMono time.Time
}

// New returns a Clock over a wall-clock source. A nil source reads time.Now.
func New(wall func() time.Time) *Clock {
	if wall == nil {
		wall = time.Now
	}
	return &Clock{wall: wall}
}

var process = New(nil)

// Now returns the process's steadied wall time.
func Now() time.Time { return process.Now() }

// Since returns the time elapsed since a stored wall time, read on the
// process's steadied clock. A stored time in the future counts as now.
func Since(t time.Time) time.Duration { return process.Since(t) }

// SinceMs is Since for a stored time in Unix milliseconds.
func SinceMs(ms int64) time.Duration { return process.Since(time.UnixMilli(ms)) }

// NowMs returns Now in Unix milliseconds.
func NowMs() int64 { return process.Now().UnixMilli() }

// Now returns the anchor's wall time advanced by the monotonic time elapsed
// since the anchor.
func (c *Clock) Now() time.Time {
	mono := time.Now()
	wall := c.wall().Round(0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.anchored {
		c.anchored, c.anchorWall, c.anchorMono = true, wall, mono
		return wall
	}
	steady := c.anchorWall.Add(mono.Sub(c.anchorMono))
	if gap := wall.Sub(steady); gap > Reanchor || gap < -Reanchor {
		c.anchorWall, c.anchorMono = wall, mono
		return wall
	}
	return steady
}

// Since returns the time elapsed since t; a t in the future counts as now.
func (c *Clock) Since(t time.Time) time.Duration {
	return max(c.Now().Sub(t.Round(0)), 0)
}

// DeadlineMs turns a deadline in Unix milliseconds, received from another
// process, into a time that keeps the monotonic reading: the time left is
// read once on the wall clock and then counts down on the monotonic clock.
func DeadlineMs(ms int64) time.Time {
	now := time.Now()
	return now.Add(time.UnixMilli(ms).Sub(now.Round(0)))
}
