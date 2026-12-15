package listen

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sync/atomic"
	"time"

	api "github.com/openabstractions/abstraction-identity/go/abstraction/identity/api"
)

// DefaultIOIdle is how long a receiver waits for the next byte of a frame it
// has begun reading or writing, and for the first byte of a single exchange.
// It limits stalled I/O and never the call.
const DefaultIOIdle = time.Duration(api.IPCIoIdleMs) * time.Millisecond

var ioIdle atomic.Int64

func init() { ioIdle.Store(int64(DefaultIOIdle)) }

// IOIdle is the receivers' current stalled-I/O limit.
func IOIdle() time.Duration { return time.Duration(ioIdle.Load()) }

// SetIOIdle sets the receivers' stalled-I/O limit and returns a function that
// restores the previous one. A test sets it short to see a stall end.
func SetIOIdle(d time.Duration) (restore func()) {
	if d <= 0 {
		d = DefaultIOIdle
	}
	previous := ioIdle.Swap(int64(d))
	return func() { ioIdle.Store(previous) }
}

type deadliner interface {
	SetDeadline(time.Time) error
}

// idleReader moves the connection's deadline forward before every read, so a
// read ends only when no byte arrives for the idle limit.
type idleReader struct {
	r    io.Reader
	d    deadliner
	idle time.Duration
}

func (r idleReader) Read(p []byte) (int, error) {
	if err := r.d.SetDeadline(time.Now().Add(r.idle)); err != nil {
		// A connection its peer already closed refuses a deadline; the read
		// reports what the caller sent before the close, or the end.
		n, readErr := r.r.Read(p)
		if readErr == nil && n == 0 {
			readErr = err
		}
		return n, readErr
	}
	return r.r.Read(p)
}

// idleChunk is the most one write hands the connection under one deadline.
const idleChunk = 64 << 10

// idleWriter writes in chunks, each under a fresh deadline, so a write ends
// only when the peer takes no byte for the idle limit.
type idleWriter struct {
	w    io.Writer
	d    deadliner
	idle time.Duration
}

func (w idleWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), idleChunk)
		if err := w.d.SetDeadline(time.Now().Add(w.idle)); err != nil {
			return written, err
		}
		m, err := w.w.Write(p[:n])
		written += m
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}

// watchOverrun notes when the call's context ends, so Close can report a
// handler that returned long after it.
func (k *FramedCall) watchOverrun() {
	k.overrunStop = context.AfterFunc(k.ctx, k.markEnded)
	// The call also ends at the caller's timeout_ms.
	if k.hasTimeout {
		k.overrunTimer = time.AfterFunc(time.Until(k.receivedAt.Add(time.Duration(k.timeoutMs)*time.Millisecond)), k.markEnded)
	}
}

// markEnded keeps the first moment the call ended, with its monotonic
// reading, so a corrected wall clock does not change the overrun.
func (k *FramedCall) markEnded() {
	now := time.Now()
	k.ended.CompareAndSwap(nil, &now)
}

// watchParkedOverrun moves the watch to a parked call's own context and
// reply time: the context the call was read under ends when the call parks,
// and the call itself ends with the park.
func (k *FramedCall) watchParkedOverrun(parked context.Context, replyBy time.Time) {
	if k.overrunStop == nil {
		return
	}
	k.overrunStop()
	if k.overrunTimer != nil {
		k.overrunTimer.Stop()
		k.overrunTimer = nil
	}
	k.overrunStop = context.AfterFunc(parked, k.markEnded)
	if !replyBy.IsZero() {
		k.overrunTimer = time.AfterFunc(time.Until(replyBy), k.markEnded)
	}
}

// reportOverrun logs a handler that returned more than IOIdle after its
// context ended: a handler that does not honour its context. The line names
// the call's service and method and the overrun.
func (k *FramedCall) reportOverrun() {
	if k.overrunTimer != nil {
		k.overrunTimer.Stop()
	}
	ended := k.ended.Load()
	if ended == nil {
		return
	}
	if overrun := time.Since(*ended); overrun > IOIdle() {
		service, method := frameServiceMethod(k.Frame)
		log.Printf("listen: handler of %s.%s returned %v after its call ended", service, method, overrun.Round(time.Millisecond))
	}
}

// frameServiceMethod reads the service and method a request names, for a log
// line. A frame it cannot read names neither.
func frameServiceMethod(frame []byte) (service, method string) {
	var envelope struct {
		Service string `json:"service"`
		Method  string `json:"method"`
	}
	//unchecked: a frame that does not decode leaves both names empty in the log line
	json.Unmarshal(frame, &envelope)
	return envelope.Service, envelope.Method
}
