package listen

import (
	"math"
	"time"
)

// WithDefaults fills the unset frame size, which then bounds replies while the
// endpoint's answer bounds requests, and snapshots independently supplied
// server expectations. The duration parameter is retained for compatibility.
// Callers set an explicit budget with Timeout or a call context.
func (c FrameClient) WithDefaults(_ time.Duration, maxFrame uint32) FrameClient {
	if c.MaxFrame == 0 {
		c.MaxFrame, c.defaultMax = maxFrame, maxFrame
	}
	if c.Server != nil {
		server := *c.Server
		if server.Process != nil {
			process := *server.Process
			server.Process = &process
		}
		c.Server = &server
	}
	return c
}

// WithWait extends a time limit the caller configured by a call's own wait,
// the time the receiver may hold the reply (an observe's wait_ms). A client
// with no limit, or with a negative one, is returned unchanged: an undated
// call stays undated (IPC-D1), and the caller's context deadline, when it has
// one, remains the whole budget. The sum saturates at the largest duration.
func (c FrameClient) WithWait(wait time.Duration) FrameClient {
	if c.Timeout > 0 && wait > 0 {
		c.Timeout = min(c.Timeout, math.MaxInt64-wait) + wait
	}
	return c
}

// WithCallWait is WithWait for one generated call that declares a wait
// (its wait_ms): the generated client widens its transport through it, as a
// resolver widens the limit by the longest wait of a service.
func (c FrameClient) WithCallWait(wait time.Duration) any { return c.WithWait(wait) }

// WithCallWait widens the adapted client's own limit by one call's declared
// wait; the retained context's deadline stays the whole budget.
func (c contextFrameClient) WithCallWait(wait time.Duration) any {
	return contextFrameClient{client: c.client.WithWait(wait), ctx: c.ctx}
}
