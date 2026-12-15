package listen

import (
	"context"
	"encoding/json"
	"os"
	"sync/atomic"
	"time"
)

// waitForPlace claims the host's place for this whole request. While every
// place is held the request waits, undispatched, until a place frees, the
// caller's timeout_ms runs out or the receiver stops. A receiver that stops
// answers the request unavailable, detail stopping, so the caller may repeat
// it.
func (k *FramedCall) waitForPlace(parent context.Context, c Conn, caller RequestCaller, frame []byte) error {
	return k.waitForPlaceOf(parent, c, caller, frame, int64(len(frame)))
}

// waitForPlaceOf is waitForPlace for a request of size bytes, whose stopping
// answer names frame's method.
func (k *FramedCall) waitForPlaceOf(parent context.Context, c Conn, caller RequestCaller, frame []byte, size int64) error {
	waiting := func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(k.ctx)
		if k.hasTimeout {
			ctx, cancel = context.WithTimeout(k.ctx, time.Duration(k.timeoutMs)*time.Millisecond)
		}
		return ctx, watchCallerClose(c, cancel)
	}
	// The receiver's stop must not close the connection before the
	// stopping answer is written; the close follows the claim.
	k.mu.Lock()
	armed := k.stop != nil && k.stop()
	k.mu.Unlock()
	if v, ok := pendingAdmissions.Load(c); ok {
		k.place = v.(*Place)
	}
	err := claimPlace(waiting, c, caller, size)
	if armed && err == nil {
		k.mu.Lock()
		k.stop = context.AfterFunc(k.ctx, func() { k.abort(nil) })
		k.mu.Unlock()
	}
	if err != nil && parent.Err() != nil {
		//unchecked: the caller reads the answer or sees the connection close
		writeStopping(c, frame)
	}
	return err
}

// maxEnvelopeTimeoutMs is 100 years: a larger timeout_ms reads as absent.
const maxEnvelopeTimeoutMs = int64(100 * 365 * 24 * 3600 * 1000)

// frameTimeoutMs reads the caller's remaining time a request carries.
func frameTimeoutMs(frame []byte) (int64, bool) {
	var envelope struct {
		TimeoutMs *int64 `json:"timeout_ms"`
	}
	if json.Unmarshal(frame, &envelope) != nil || envelope.TimeoutMs == nil || *envelope.TimeoutMs < 0 || *envelope.TimeoutMs > maxEnvelopeTimeoutMs {
		return 0, false
	}
	return *envelope.TimeoutMs, true
}

// writeStopping answers frame's call unavailable with detail stopping.
func writeStopping(c Conn, frame []byte) error {
	reply, err := stoppingReply(frame)
	if err != nil {
		return err
	}
	if d, ok := c.(deadliner); ok {
		if err := d.SetDeadline(time.Now().Add(IOIdle())); err != nil {
			return err
		}
	}
	return writeFrame(c, reply, uint32(len(reply)))
}

// stoppingReply is the answer unavailable, detail stopping, to frame's
// method: the request was never dispatched and may be sent again.
func stoppingReply(frame []byte) ([]byte, error) {
	service, method := frameServiceMethod(frame)
	type serviceError struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	return json.Marshal(struct {
		Version int32        `json:"version"`
		Service string       `json:"service"`
		Method  string       `json:"method"`
		Ok      bool         `json:"ok"`
		Payload serviceError `json:"payload"`
	}{1, service, method, false, serviceError{"unavailable", "stopping"}})
}

// watchCallerClose ends a wait in the line when the caller of a single
// exchange closes its connection. The returned function stops the watch,
// leaves the connection as the request left it, and runs cancel. A session
// or channel call, or a message, is watched by its own transport.
func watchCallerClose(c Conn, cancel context.CancelFunc) context.CancelFunc {
	d, ok := c.(deadliner)
	switch c.(type) {
	case *sessionCall, *channelCall, messageReceiver:
		ok = false
	}
	if !ok {
		return cancel
	}
	var stopping atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := waitFrameEOF(c)
		if !stopping.Load() || !os.IsTimeout(err) {
			cancel()
		}
	}()
	return func() {
		stopping.Store(true)
		//unchecked: a failed deadline leaves the read to the caller's close
		d.SetDeadline(time.Now())
		<-done
		//unchecked: the next read or write sets its own deadline
		d.SetDeadline(time.Time{})
		cancel()
	}
}

// newConnection reports a single exchange on a connection of its own, as
// opposed to a call on a session or channel.
func newConnection(c Conn) bool {
	switch c.(type) {
	case *sessionCall, *channelCall, messageReceiver:
		return false
	}
	return true
}
