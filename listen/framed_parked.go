package listen

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

type parkedFramedCall struct {
	call    *sessionCall
	replyBy time.Time
}

// FramedCall.mu prevents reuse while this interrupts a Write that may hold
// the session call mutex. A failed deadline update leaves a broken transport.
func (p *parkedFramedCall) interruptIO() {
	//unchecked: the caller proceeds with abort or close on a broken transport
	p.call.s.pc.SetDeadline(time.Now())
}

func (p *parkedFramedCall) stopping() bool {
	select {
	case <-p.call.s.l.done:
		return true
	default:
		return false
	}
}

func contextBeforeDeadline(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); ok && !time.Now().Before(end) {
		return context.DeadlineExceeded
	}
	return nil
}

// promoteParked is for a dispatcher that has validated the local session's
// hello and this exact IPC-A5 request. Pass its undated receiver lifetime,
// independent of ReceiveFramed's bounded context. replyBy is the explicit
// hard wire budget end, or zero. The observation owns any earlier read cutoff.
// After promotion, use WaitContext for the observation's native EOF lifetime.
// Call this before sharing the call with a waiter or starting its reply.
func (k *FramedCall) promoteParked(lifetime context.Context, replyBy time.Time) error {
	if _, bounded := lifetime.Deadline(); bounded {
		return ErrSessionProtocol
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return net.ErrClosed
	}
	call, kept := k.conn.(*sessionCall)
	if !kept || call.oneWay || k.park != nil || k.waitCancel != nil {
		return ErrSessionProtocol
	}
	park := &parkedFramedCall{call: call, replyBy: replyBy}
	if park.stopping() {
		return net.ErrClosed
	}
	if err := lifetime.Err(); err != nil {
		return err
	}
	if err := contextBeforeDeadline(k.ctx); err != nil {
		return err
	}
	if err := call.SetDeadline(time.Time{}); err != nil {
		call.abort()
		return err
	}
	if err := contextBeforeDeadline(k.ctx); err != nil {
		call.abort()
		return err
	}
	if err := lifetime.Err(); err != nil {
		call.abort()
		return err
	}
	if park.stopping() {
		call.abort()
		return net.ErrClosed
	}
	oldStop, oldCancel := k.stop, k.cancel
	ctx, cancel := context.WithCancel(lifetime)
	k.ctx, k.cancel, k.park = ctx, cancel, park
	k.stop = context.AfterFunc(ctx, func() { k.abort(park) })
	k.watchParkedOverrun(ctx, replyBy)
	oldStop()
	oldCancel()
	go func() {
		select {
		case <-call.s.l.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return nil
}

// A byte sent before the reply abandons the park, including a partial
// control word. An idle kept session never needs to finish reading that word.
func waitParkedPeer(r io.Reader) error {
	var b [1]byte
	n, err := r.Read(b[:])
	if n != 0 {
		return ErrUnexpectedResponse
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return io.ErrNoProgress
	}
	return err
}

func (k *FramedCall) checkParkedReplyLocked() error {
	if k.closed || k.park.stopping() {
		return net.ErrClosed
	}
	if err := k.waitCtx.Err(); err != nil {
		return err
	}
	if !k.park.replyBy.IsZero() && !time.Now().Before(k.park.replyBy) {
		return context.DeadlineExceeded
	}
	return nil
}

func (k *FramedCall) admitParkedReply() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.checkParkedReplyLocked(); err != nil {
		return err
	}
	if err := k.park.call.SetDeadline(k.park.replyBy); err != nil {
		return err
	}
	// Make the no-send decision after this possibly blocking native call.
	return k.checkParkedReplyLocked()
}

func (k *FramedCall) writeParkedReply(frame []byte) error {
	if err := k.admitParkedReply(); err != nil {
		return err
	}
	err := writeFrame(k.conn, frame, k.limit)
	if err == nil {
		err = waitFrameEOF(k.conn)
	}
	if os.IsTimeout(err) && !k.park.replyBy.IsZero() && !time.Now().Before(k.park.replyBy) {
		return context.DeadlineExceeded
	}
	return err
}
