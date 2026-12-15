package listen

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// FrameSession owns an independently verified framed connection. Close
// releases it. A retired connection is never replaced or replayed for it.
type FrameSession struct {
	conn     *serverConn
	lifetime context.Context
	timeout  time.Duration
	limit    uint32
	request  uint32
	stop     func() bool
	calls    chan struct{}
}

// ErrNoSession is OpenSession's result when a verified peer declines the
// kept hello, answers with a legacy header, or closes before any hello reply.
// No application frame was sent.
var ErrNoSession = errNoSession

// OpenSession opens a dedicated local connection under this client's server
// expectation. Its lifetime is bounded by ctx and the receiver's session
// lifetime. A peer that explicitly declines returns ErrNoSession.
func (c FrameClient) OpenSession(ctx context.Context) (*FrameSession, error) {
	c = c.withRoute()
	if c.Server == nil || c.Dialer != nil {
		return nil, ErrServerUntrusted
	}
	open, cancel := frameContext(ctx, c.Timeout)
	defer cancel()
	conn, err := c.dialSession(open)
	if err != nil {
		return nil, frameError(open, err)
	}
	stop, err := conn.use(open)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	err = writeFreshSessionHeader(open, conn, sessionHello)
	if err == nil {
		var header uint32
		var bytesRead int
		header, bytesRead, err = readUint32(conn)
		if helloClosedBeforeReply(open, bytesRead, err) {
			err = ErrNoSession
		} else if err == nil {
			switch {
			case header == proofRefusalHeader:
				err = readProofRefusal(conn)
			case header == sessionClosing:
				err = net.ErrClosed
			case header == sessionAccept, header == sessionDecline, header == sessionUnsupported,
				header&helloAnswered != 0 && header&sessionFlag == 0:
				err = ErrNoSession
			case header&(sessionFlag|helloAnswered|oneWayFlag) != sessionFlag|helloAnswered:
				err = ErrSessionProtocol
			default:
				conn.capabilities = header & capabilityMask
			}
		}
	}
	if !stop() || err != nil || open.Err() != nil {
		return nil, errors.Join(frameError(open, err), conn.Close())
	}
	//unchecked: best-effort close after the session owner cancels.
	end := context.AfterFunc(ctx, func() { conn.closeFrom(ctx) })
	return &FrameSession{conn: conn, lifetime: ctx, timeout: c.Timeout, limit: frameLimit(c.MaxFrame), request: c.requestLimit(conn.capabilities), stop: end, calls: make(chan struct{}, 1)}, nil
}

// RetainParkedServerProcess takes an independent pin from this verified
// client's exact native peer if its hello negotiated parked waits. Close
// the returned pin. Retirement of the session does not close the pin.
func (s *FrameSession) RetainParkedServerProcess() (*identity.Binding, error) {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if err := s.lifetime.Err(); err != nil {
		return nil, err
	}
	if c.binding == nil || c.capabilities&capabilityParkedWait == 0 {
		return nil, identity.ErrNoBinding
	}
	// c.ctx belongs to a completed hello or exchange here. Check the
	// expectation again without treating that call's end as session loss.
	if err := c.expectation.check(c.binding); err != nil {
		return nil, errors.Join(ErrServerUntrusted, err)
	}
	pin, err := c.binding.RetainProcess()
	if err != nil {
		return nil, err
	}
	if err := s.lifetime.Err(); err != nil {
		_ = pin.Close()
		return nil, err
	}
	return pin, nil
}

// ExchangeFrameContext runs one exchange on this exact session.
func (s *FrameSession) ExchangeFrameContext(parent context.Context, frame []byte) ([]byte, error) {
	return s.exchangeFrameContext(parent, frame, nil)
}

// ExchangeFrameTimedContext is ExchangeFrameContext for a generated client's
// request: on a session whose server reads timeout_ms, the frame sent is
// timed's, built with the call's remaining milliseconds.
func (s *FrameSession) ExchangeFrameTimedContext(parent context.Context, frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	return s.exchangeFrameContext(parent, frame, timed)
}

// ExchangeFrame runs one exchange on this exact session within its own
// lifetime. It makes the session a generated client's transport: the
// client's WithContext supplies a context, and its parked waits use
// ExchangeFrameParkedContext.
func (s *FrameSession) ExchangeFrame(frame []byte) ([]byte, error) {
	return s.ExchangeFrameContext(s.lifetime, frame)
}

// ExchangeFrameTimed is ExchangeFrame for a generated client's request.
func (s *FrameSession) ExchangeFrameTimed(frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	return s.exchangeFrameContext(s.lifetime, frame, timed)
}

func (s *FrameSession) checkFrame(ctx context.Context, frame []byte) error {
	if err := checkOutgoing(ctx, frame); err != nil {
		return err
	}
	if uint64(len(frame)) > uint64(s.request) || uint64(len(frame)) >= uint64(lengthMask) {
		return errRequestTooLarge
	}
	return nil
}

func (s *FrameSession) exchangeFrameContext(parent context.Context, frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	ctx, cancel := frameContext(parent, s.timeout)
	defer cancel()
	if err := s.checkFrame(ctx, frame); err != nil {
		return nil, err
	}
	if err := s.beginCall(ctx); err != nil {
		return nil, err
	}
	defer s.endCall()
	if timed != nil {
		var err error
		frame, err = timedFrame(ctx, frame, timed, s.conn.capabilities, timedLimit(frame, s.request, s.conn.capabilities))
		if err != nil {
			return nil, err
		}
		if err := s.checkFrame(ctx, frame); err != nil {
			return nil, err
		}
	}
	stop, err := s.conn.use(ctx)
	if err != nil {
		return nil, err
	}
	defer stop()
	if err := writeHeaded(s.conn, sessionFlags(frame, false), frame); err != nil {
		err = refusalAfterWriteError(ctx, s.conn, err, false)
		return nil, errors.Join(frameError(ctx, err), s.Close())
	}
	reply, kept, err := s.readReply(s.conn)
	if err != nil || !kept {
		err = errors.Join(frameError(ctx, err), s.Close())
	}
	return reply, err
}

func (s *FrameSession) beginCall(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.calls <- struct{}{}:
		if err := sessionContextError(ctx); err != nil {
			s.endCall()
			return err
		}
		return nil
	}
}

func (s *FrameSession) endCall() { <-s.calls }

func sessionContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (s *FrameSession) readReply(reader io.Reader) ([]byte, bool, error) {
	header, _, err := readUint32(reader)
	if err == nil {
		refusal, refused := readRefusal(header, reader)
		switch {
		case header == sessionClosing:
			err = net.ErrClosed
		case refused:
			err = refusal
		case header&oneWayFlag != 0:
			err = ErrSessionProtocol
		}
	}
	if err != nil {
		return nil, false, err
	}
	reply, err := readFrameBody(reader, header&lengthMask, s.limit)
	return reply, header&sessionFlag != 0, err
}

func (s *FrameSession) Close() error {
	s.stop()
	return s.conn.Close()
}
