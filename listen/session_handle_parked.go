package listen

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const capabilityParkedWait uint32 = 1 << 1

// ExchangeFrameParkedContext is the generated wait transport for this exact
// verified local session. frame and timed supply the ordinary envelope.
// parked encodes an eligible wait with the wire budget or nil when absent.
// expired reports the caller's own deadline after a complete parked send.
// It carries no response, and the session has ended.
func (s *FrameSession) ExchangeFrameParkedContext(parent context.Context, frame []byte,
	timed func(int64) ([]byte, error), parked func(*int64) ([]byte, error),
) (reply []byte, expired bool, err error) {
	if s.conn.capabilities&capabilityParkedWait == 0 || parked == nil {
		reply, err := s.exchangeFrameContext(parent, frame, timed)
		return reply, false, err
	}
	ctx, cancel := frameContext(parent, 0)
	defer cancel()
	if err := s.checkFrame(ctx, frame); err != nil {
		return nil, false, err
	}
	if err := s.beginCall(ctx); err != nil {
		return nil, false, err
	}
	defer s.endCall()
	var budget *int64
	deadline, bounded := ctx.Deadline()
	if bounded && s.conn.capabilities&CapabilityTimeout != 0 {
		left := time.Until(deadline)
		ms := int64(0)
		if left > 0 {
			ms = int64((left-1)/time.Millisecond) + 1
		}
		budget = &ms
	}
	out, err := parked(budget)
	if err != nil {
		return nil, false, err
	}
	if err := s.checkFrame(ctx, out); err != nil {
		return nil, false, err
	}
	if err := sessionContextError(ctx); err != nil {
		return nil, false, err
	}
	stop, err := s.conn.use(ctx)
	if err != nil {
		return nil, false, errors.Join(err, s.Close())
	}
	defer stop()
	reader := &parkedSessionReader{conn: s.conn}
	err = writeHeaded(s.conn, sessionFlags(out, false), out)
	writtenAt := time.Now()
	if err != nil {
		err = refusalAfterWriteError(ctx, reader, err, false)
		return nil, false, errors.Join(err, s.Close())
	}
	if bounded && !writtenAt.Before(deadline) {
		return nil, false, errors.Join(context.DeadlineExceeded, s.Close())
	}
	reply, kept, err := s.readReply(reader)
	if end := reader.callerEnd(ctx, err); end != nil {
		closeErr := s.Close()
		if errors.Is(end, context.DeadlineExceeded) {
			return nil, true, closeErr
		}
		return nil, false, errors.Join(end, closeErr)
	}
	if err != nil || !kept {
		return reply, false, errors.Join(err, s.Close())
	}
	return reply, false, nil
}

// parkedSessionReader preserves a native read failure before a post-read
// context check could overwrite it. Every byte delivered to the frame reader
// still passes the server's checks on both sides of the physical read.
type parkedSessionReader struct {
	conn       *serverConn
	failedRead time.Time
}

func (r *parkedSessionReader) Read(p []byte) (int, error) {
	if err := r.conn.check(); err != nil {
		return r.fail(time.Now(), err)
	}
	n, nativeErr := r.conn.Conn.Read(p)
	observed := time.Now()
	if checkErr := r.conn.check(); checkErr != nil && (nativeErr == nil || errors.Is(checkErr, ErrServerUntrusted)) {
		return r.fail(time.Now(), checkErr)
	}
	if nativeErr != nil {
		return r.fail(observed, nativeErr)
	}
	return n, nil
}

func (r *parkedSessionReader) fail(observed time.Time, err error) (int, error) {
	r.failedRead = observed
	return 0, err
}

func (r *parkedSessionReader) callerEnd(ctx context.Context, replyErr error) error {
	ended := sessionContextError(ctx)
	if ended == nil || replyErr == nil {
		return ended
	}
	deadline, bounded := ctx.Deadline()
	if errors.Is(ended, context.DeadlineExceeded) {
		if !r.failedRead.IsZero() && r.failedRead.Before(deadline) {
			return nil
		}
		if errors.Is(replyErr, os.ErrDeadlineExceeded) {
			return ended
		}
	}
	if errors.Is(replyErr, ended) {
		return ended
	}
	// An actual peer EOF, reset, protocol error, or native proof refusal
	// keeps its identity. Only closure attributed to the caller's context
	// can turn a local closing error into the local cutoff result.
	if r.failedRead.IsZero() || !errors.Is(replyErr, net.ErrClosed) && !errors.Is(replyErr, os.ErrClosed) && !errors.Is(replyErr, io.ErrClosedPipe) {
		return nil
	}
	r.conn.mu.Lock()
	owner, closedAt := r.conn.closedBy, r.conn.closedAt
	r.conn.mu.Unlock()
	if owner == nil || !errors.Is(owner.Err(), ended) || !r.failedRead.IsZero() && r.failedRead.Before(closedAt) {
		return nil
	}
	if bounded && errors.Is(ended, context.DeadlineExceeded) {
		ownerEnd, ownerBounded := owner.Deadline()
		if !ownerBounded || !ownerEnd.Equal(deadline) {
			return nil
		}
	}
	return ended
}
