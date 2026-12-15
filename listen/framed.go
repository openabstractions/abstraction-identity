package listen

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/callwait"
	api "github.com/openabstractions/abstraction-identity/go/abstraction/identity/api"
	"github.com/openabstractions/abstraction-identity/go/peerclose"
)

// DefaultMaxFrame is abstraction-ipc IPC-F1's default maximum frame.
const DefaultMaxFrame = uint32(api.IPCDefaultMaxFrame)

// DefaultFrameTimeout is ipc_default_call_budget_ms as a duration. No
// receiver or client library uses it to end a call.
const DefaultFrameTimeout = time.Duration(api.IPCDefaultCallBudgetMs) * time.Millisecond

// replyAfterExit is the log line of a reply withheld because its caller exited.
const replyAfterExit = "listen: the caller exited before the reply; the reply was not delivered"

var ErrFrameTooLarge = errors.New("listen: frame exceeds limit")
var ErrUnexpectedResponse = errors.New("listen: response bytes on one-way connection")
var ErrFrameDeadline = errors.New("listen: connection cannot enforce deadline")

// ErrRequestNotSent proves that the request was never dispatched: a
// custom-Dialer call failed before attempting its application frame, the
// request is over the size the client may send, or the receiver refused it for
// its size. It makes no claim about another call or retry policy. A call's
// ErrFrameTooLarge without it is a reply over the caller's maximum, whose
// request may have run.
var ErrRequestNotSent = errors.New("listen: request not sent")

// ErrRequestUncertain means a custom-Dialer call attempted its application
// frame but received no authoritative answer. Execution may have occurred.
var ErrRequestUncertain = errors.New("listen: request outcome uncertain")

func (c FrameClient) requestError(err error, attempted bool) error {
	if err == nil || c.Dialer == nil || completeRefusal(err) {
		return err
	}
	if attempted {
		return errors.Join(ErrRequestUncertain, err)
	}
	return errors.Join(ErrRequestNotSent, err)
}

func (c FrameClient) customCallError(ctx context.Context, err error, attempted bool) error {
	if completeRefusal(err) {
		return err
	}
	if normalized := frameError(ctx, err); normalized != nil && !errors.Is(err, normalized) {
		err = errors.Join(err, normalized)
	}
	return c.requestError(err, attempted)
}

// customFrameCall owns the delivery classification for authenticated custom
// streams. Even a zero-byte failed Write can hide progress inside its transport.
// A complete proof refusal remains the receiver's authoritative refusal.
// dialedCapabilities is a connection whose peer states its capability word
// when the connection opens (the remote oa-framed/2 transport).
type dialedCapabilities interface {
	ReadCapabilities() (uint32, error)
}

func (c FrameClient) customFrameCall(parent context.Context, frame []byte, oneWay bool, timed func(int64) ([]byte, error)) ([]byte, error) {
	limit := frameLimit(c.MaxFrame)
	if uint64(len(frame)) > uint64(limit) && !c.defaultFrame() {
		return nil, c.requestError(ErrFrameTooLarge, false)
	}
	ctx, cancel := frameContext(parent, c.Timeout)
	defer cancel()
	conn, close, err := c.connect(ctx)
	if err != nil {
		return nil, c.customCallError(ctx, err, false)
	}
	defer close()
	if err := ctx.Err(); err != nil {
		return nil, c.requestError(err, false)
	}
	if answerer, ok := conn.(*serverConn).Conn.(dialedCapabilities); ok {
		capabilities, err := answerer.ReadCapabilities()
		if err != nil {
			return nil, c.customCallError(ctx, err, false)
		}
		request := c.requestLimit(capabilities)
		if uint64(len(frame)) > uint64(request) {
			return nil, c.requestError(ErrFrameTooLarge, false)
		}
		send, err := timedFrame(ctx, frame, timed, capabilities, limit)
		if err != nil {
			return nil, c.customCallError(ctx, err, false)
		}
		if err := writeFrame(conn, send, request); err != nil {
			return nil, c.customCallError(ctx, refusalAfterWriteError(ctx, conn, err, false), true)
		}
		if oneWay {
			return nil, c.customCallError(ctx, waitFrameEOF(conn), true)
		}
		reply, err := readFrame(conn.(*serverConn).Conn, limit)
		if err != nil {
			return nil, c.customCallError(ctx, err, true)
		}
		return reply, nil
	}
	if uint64(len(frame)) > uint64(limit) {
		// A custom endpoint that states no capabilities answers a session hello
		// (the runtime leaf's provider endpoint).
		close()
		return c.customAskedCall(parent, frame, oneWay, limit, timed)
	}
	if err := writeFrame(conn, frame, limit); err != nil {
		return nil, c.customCallError(ctx, refusalAfterWriteError(ctx, conn, err, false), true)
	}
	if oneWay {
		return nil, c.customCallError(ctx, waitFrameEOF(conn), true)
	}
	// The custom dialer owns authentication and cannot use local Server evidence.
	// Keep its deadline/close owner, but do not let the local guard's post-read
	// cancellation check discard a complete response. Generated decoding owns the
	// opaque payload; a complete service answer remains available after cancel.
	reply, err := readFrame(conn.(*serverConn).Conn, limit)
	if err == nil {
		return reply, nil
	}
	return reply, c.customCallError(ctx, err, true)
}

// customAskedCall sends a frame over the client's default maximum through a
// custom dialer. It reads the endpoint's capability answer first and refuses
// the frame before any of it is written when the stated size does not hold it.
// The request travels as a session request when the endpoint opens a
// session and as one plain exchange when it serves this connection once.
func (c FrameClient) customAskedCall(parent context.Context, frame []byte, oneWay bool, limit uint32, timed func(int64) ([]byte, error)) ([]byte, error) {
	ctx, cancel := frameContext(parent, c.Timeout)
	defer cancel()
	for attempt := 0; attempt < sessionAttempts; attempt++ {
		conn, close, err := c.connect(ctx)
		if err != nil {
			return nil, c.customCallError(ctx, err, false)
		}
		reply, retry, err := c.customAskedOn(ctx, conn, frame, oneWay, limit, timed)
		close()
		if retry {
			continue
		}
		return reply, err
	}
	return nil, ErrSessionProtocol
}

func (c FrameClient) customAskedOn(ctx context.Context, conn net.Conn, frame []byte, oneWay bool, limit uint32, timed func(int64) ([]byte, error)) ([]byte, bool, error) {
	if err := writeFreshSessionHeader(ctx, conn, sessionHello); err != nil {
		return nil, false, c.customCallError(ctx, err, false)
	}
	ack, n, err := readUint32(conn)
	switch {
	case err == nil && ack == proofRefusalHeader:
		return nil, false, readProofRefusal(conn)
	case helloClosedBeforeReply(ctx, n, err):
		return nil, false, c.requestError(ErrFrameTooLarge, false)
	case err != nil:
		return nil, false, c.customCallError(ctx, err, false)
	case ack == sessionClosing:
		return nil, true, nil
	case ack == sessionAccept || ack == sessionDecline || ack == sessionUnsupported:
		// A receiver that predates the capability answer read the hello as an
		// oversized request and refused it: it states no size.
		return nil, false, c.requestError(ErrFrameTooLarge, false)
	case ack&helloAnswered == 0 || ack&oneWayFlag != 0 && ack&sessionFlag != 0:
		return nil, false, ErrSessionProtocol
	}
	capabilities := ack & capabilityMask
	request := c.requestLimit(capabilities)
	if uint64(len(frame)) > uint64(request) {
		return nil, false, c.requestError(ErrFrameTooLarge, false)
	}
	send, err := timedFrame(ctx, frame, timed, capabilities, limit)
	if err != nil {
		return nil, false, c.customCallError(ctx, err, false)
	}
	if ack&sessionFlag == 0 {
		if err := writeFrame(conn, send, request); err != nil {
			return nil, false, c.customCallError(ctx, refusalAfterWriteError(ctx, conn, err, false), true)
		}
		if oneWay {
			return nil, false, c.customCallError(ctx, waitFrameEOF(conn), true)
		}
		reply, err := readFrame(conn, limit)
		if err != nil {
			return nil, false, c.customCallError(ctx, err, true)
		}
		return reply, false, nil
	}
	if _, err := writeHeadedCount(conn, sessionFlags(send, oneWay), send); err != nil {
		return nil, false, c.customCallError(ctx, refusalAfterWriteError(ctx, conn, err, false), true)
	}
	header, _, err := readUint32(conn)
	if err != nil {
		return nil, false, c.customCallError(ctx, err, true)
	}
	if header == sessionClosing {
		return nil, true, nil
	}
	if refusal, ok := readRefusal(header, conn); ok {
		return nil, false, refusal
	}
	if header&oneWayFlag != 0 {
		return nil, false, ErrSessionProtocol
	}
	length := header & lengthMask
	if oneWay {
		if length != 0 {
			return nil, false, ErrUnexpectedResponse
		}
		return nil, false, nil
	}
	reply, err := readFrameBody(conn, length, limit)
	if err != nil {
		return nil, false, c.customCallError(ctx, err, true)
	}
	return reply, false, nil
}

func frameLimit(n uint32) uint32 {
	if n == 0 {
		return DefaultMaxFrame
	}
	if n > lengthMask {
		return lengthMask
	}
	return n
}
func writeFrame(w io.Writer, frame []byte, limit uint32) error {
	if uint64(len(frame)) > uint64(limit) {
		return ErrFrameTooLarge
	}
	return writeHeaded(w, uint32(len(frame)), frame)
}

// writeHeaded writes a header value and its payload, in one write when the
// payload is small: each write is a system call, and on some hosts a wakeup.
func writeHeaded(w io.Writer, header uint32, frame []byte) error {
	_, err := writeHeadedCount(w, header, frame)
	return err
}

// writeHeadedCount reports bytes accepted even when Write also reports an
// error. The count describes this write's progress; it does not authorize replay.
func writeHeadedCount(w io.Writer, header uint32, frame []byte) (int, error) {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], header)
	parts := [][]byte{h[:], frame}
	if len(frame) <= 64<<10 {
		joined := make([]byte, 4+len(frame))
		copy(joined, h[:])
		copy(joined[4:], frame)
		parts = [][]byte{joined}
	}
	written := 0
	for _, part := range parts {
		for len(part) > 0 {
			n, err := w.Write(part)
			if n < 0 || n > len(part) {
				return written, io.ErrShortWrite
			}
			written += n
			if err != nil {
				return written, err
			}
			if n <= 0 {
				return written, io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return written, nil
}
func readFrame(r io.Reader, limit uint32) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if refusal, ok := readRefusal(n, r); ok {
		return nil, refusal
	}
	return readFrameBody(r, n, limit)
}

// WriteFrameTo writes the shared bounded wire frame to an authenticated stream.
// Its owner supplies deadlines, cancellation, authentication and connection lifetime.
func WriteFrameTo(w io.Writer, frame []byte, limit uint32) error {
	return writeFrame(w, frame, frameLimit(limit))
}

// ReadFrameFrom reads one complete bounded frame from an authenticated stream.
// A zero limit selects DefaultMaxFrame. Oversized headers allocate no payload.
func ReadFrameFrom(r io.Reader, limit uint32) ([]byte, error) {
	return readFrame(r, frameLimit(limit))
}
func readFrameBody(r io.Reader, n, limit uint32) ([]byte, error) {
	if n > limit || uint64(n) > uint64(^uint(0)>>1) {
		return nil, ErrFrameTooLarge
	}
	frame := make([]byte, int(n))
	_, err := io.ReadFull(r, frame)
	if err != nil {
		return nil, err
	}
	return frame, nil
}
func waitFrameEOF(r io.Reader) error {
	var b [1]byte
	n, err := r.Read(b[:])
	if n != 0 {
		if b[0] == 0xFF {
			var rest [3]byte
			if _, readErr := io.ReadFull(r, rest[:]); readErr != nil {
				return readErr
			}
			if refusal, ok := readRefusal(binary.BigEndian.Uint32([]byte{b[0], rest[0], rest[1], rest[2]}), r); ok {
				return refusal
			}
		}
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
func frameContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline || timeout == 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, timeout)
}
func frameError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Native I/O can report the configured deadline before the context timer's
	// callback runs. Preserve the same typed waiting outcome in either ordering.
	// A server that read timeout_ms ends an unanswered call by closing it at
	// its deadline, which is never before the caller's. That close can also
	// arrive before the caller's own timer has run.
	if os.IsTimeout(err) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || writeSignalsClosedPeer(err) {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
	}
	return err
}

// FrameClient exchanges framed calls. The call budget spans every phase.
type FrameClient struct {
	Endpoint string
	// Timeout applies when the call has no deadline. Zero leaves the call undated.
	Timeout time.Duration
	// MaxFrame bounds requests and replies. At zero replies use the default
	// frame size, and requests the size the endpoint states.
	MaxFrame uint32
	// Server is independent caller-supplied trust evidence. Nil preserves the
	// legacy unverified-server mode; endpoint selection alone proves no identity.
	Server *ServerExpectation
	// Dialer is an explicitly selected, authenticated stream provider. It must
	// honor ctx through connection and authentication and return an owned stream.
	// Nil uses the local platform dialer. Remote identities belong to their
	// transport; a custom Dialer cannot be combined with local Server evidence.
	Dialer func(context.Context, string) (net.Conn, error)
	// Sessions lets a call to an endpoint that predates channels use the
	// sequential session pool (FRAMING.md "Sessions"). Every call through
	// the local platform dialer first goes on the endpoint's channel
	// (FRAMING.md "Channels"), which this process opens once and keeps.
	Sessions bool
	// noChannel keeps calls off channels: the older forms' tests and the
	// call-cost benchmark of a fresh connection per call use it.
	noChannel bool
	// defaultMax is the MaxFrame WithDefaults filled in, which bounds replies
	// and leaves the request size to the endpoint's answer.
	defaultMax uint32
}

// WithContext adapts generated context-free transport interfaces for one call.
// The adapter retains ctx; create it per operation and keep the FrameClient for
// reuse with fresh contexts. A deadline on ctx supplies the call budget.
func (c FrameClient) WithContext(ctx context.Context) contextFrameClient {
	return contextFrameClient{client: c, ctx: ctx}
}

type contextFrameClient struct {
	client FrameClient
	ctx    context.Context
}

func (c contextFrameClient) WriteFrame(frame []byte) error {
	if err := c.ctx.Err(); err != nil {
		return c.client.requestError(err, false)
	}
	return c.client.WriteFrameContext(c.ctx, frame)
}
func (c contextFrameClient) ExchangeFrame(frame []byte) ([]byte, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, c.client.requestError(err, false)
	}
	return c.client.ExchangeFrameContext(c.ctx, frame)
}
func (c contextFrameClient) ExchangeFrameTimed(frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, c.client.requestError(err, false)
	}
	return c.client.ExchangeFrameTimedContext(c.ctx, frame, timed)
}

func (c FrameClient) WriteFrame(frame []byte) error {
	return c.WriteFrameContext(context.Background(), frame)
}
func (c FrameClient) ExchangeFrame(frame []byte) ([]byte, error) {
	return c.ExchangeFrameContext(context.Background(), frame)
}
func (c FrameClient) ExchangeFrameTimed(frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	return c.ExchangeFrameTimedContext(context.Background(), frame, timed)
}
func (c FrameClient) connect(ctx context.Context) (net.Conn, func(), error) {
	if c.Dialer != nil && c.Server != nil {
		return nil, nil, fmt.Errorf("%w: custom transport with local server expectation", ErrServerUntrusted)
	}
	if c.Server != nil {
		if err := c.Server.validate(); err != nil {
			return nil, nil, err
		}
	}
	dial := c.Dialer
	if dial == nil {
		dial = dialFramed
	}
	conn, err := dial(ctx, c.Endpoint)
	if err != nil {
		return nil, nil, err
	}
	if c.Dialer != nil {
		// An engine's inherited endpoint is AF_UNIX, whose close Windows can lose.
		conn = peerclose.Watch(conn)
	}
	connectedAt := time.Now() // successful dial, after any activation/retry wait
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, nil, err
	}
	guard := &serverConn{Conn: conn, ctx: ctx}
	stop := context.AfterFunc(ctx, func() { guard.Close() })
	if err := guard.authenticate(c.Server, connectedAt); err != nil {
		stop()
		guard.Close()
		return nil, nil, err
	}
	return guard, func() { stop(); guard.Close() }, nil
}
func (c FrameClient) WriteFrameContext(parent context.Context, frame []byte) error {
	c = c.withRoute()
	if err := checkOutgoing(parent, frame); err != nil {
		return err
	}
	if c.Dialer != nil {
		_, err := c.customFrameCall(parent, frame, true, nil)
		return err
	}
	limit := frameLimit(c.MaxFrame)
	large := uint64(len(frame)) > uint64(limit)
	if large && !c.asks(len(frame)) {
		return errRequestTooLarge
	}
	ctx, cancel := frameContext(parent, c.Timeout)
	defer cancel()
	if _, handled, err := c.messageFrameCall(ctx, frame, true); handled {
		return frameError(ctx, err)
	}
	if large || c.channels(len(frame)) {
		_, err := c.channelCall(ctx, frame, limit, true, nil)
		if large && errors.Is(err, errNoChannel) {
			return errRequestTooLarge
		}
		if !errors.Is(err, errNoChannel) {
			return frameError(ctx, err)
		}
	}
	if c.sessions(len(frame)) {
		_, err := c.sessionCall(ctx, frame, limit, true, nil)
		if !errors.Is(err, errNoSession) {
			return frameError(ctx, err)
		}
		frames.markSingle(c.poolKey(), time.Now())
	}
	conn, close, err := c.connect(ctx)
	if err != nil {
		return frameError(ctx, err)
	}
	defer close()
	if err = writeFrame(conn, frame, limit); err != nil {
		return frameError(ctx, refusalAfterWriteError(ctx, conn, err, false))
	}
	err = waitFrameEOF(conn)
	return frameError(ctx, err)
}

// sessions reports whether a call asks for a session: Sessions, the local
// dialer, and an endpoint not known to refuse them.
func (c FrameClient) sessions(length int) bool {
	return c.Sessions && c.Dialer == nil && uint64(length) < uint64(lengthMask) &&
		!frames.isSingle(c.poolKey(), time.Now())
}
func (c FrameClient) ExchangeFrameContext(parent context.Context, frame []byte) ([]byte, error) {
	return c.exchange(parent, frame, nil)
}

// ExchangeFrameTimedContext is ExchangeFrameContext for a generated client's
// request. On a session whose server reads timeout_ms (IPC-S6), the frame
// sent is timed's, built with the call's remaining milliseconds as it is
// written; every other path sends frame.
func (c FrameClient) ExchangeFrameTimedContext(parent context.Context, frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	return c.exchange(parent, frame, timed)
}

func (c FrameClient) exchange(parent context.Context, frame []byte, timed func(int64) ([]byte, error)) ([]byte, error) {
	c = c.withRoute()
	if err := checkOutgoing(parent, frame); err != nil {
		return nil, err
	}
	if c.Dialer != nil {
		return c.customFrameCall(parent, frame, false, timed)
	}
	limit := frameLimit(c.MaxFrame)
	large := uint64(len(frame)) > uint64(limit)
	if large && !c.asks(len(frame)) {
		return nil, errRequestTooLarge
	}
	ctx, cancel := frameContext(parent, c.Timeout)
	defer cancel()
	if reply, handled, err := c.messageFrameCall(ctx, frame, false); handled {
		return reply, frameError(ctx, err)
	}
	if large || c.channels(len(frame)) {
		reply, err := c.channelCall(ctx, frame, limit, false, timed)
		if large && errors.Is(err, errNoChannel) {
			// The endpoint predates the answer, so it states no size.
			return nil, errRequestTooLarge
		}
		if !errors.Is(err, errNoChannel) {
			return reply, frameError(ctx, err)
		}
	}
	if c.sessions(len(frame)) {
		reply, err := c.sessionCall(ctx, frame, limit, false, timed)
		if !errors.Is(err, errNoSession) {
			return reply, frameError(ctx, err)
		}
		frames.markSingle(c.poolKey(), time.Now())
	}
	conn, close, err := c.connect(ctx)
	if err != nil {
		return nil, frameError(ctx, err)
	}
	defer close()
	if err = writeFrame(conn, frame, limit); err != nil {
		return nil, frameError(ctx, refusalAfterWriteError(ctx, conn, err, false))
	}
	reply, err := readFrame(conn, limit)
	return reply, frameError(ctx, err)
}

// FramedCall owns the connection and binding; only ReceiveFramed constructs it.
type FramedCall struct {
	Frame   []byte
	charged atomic.Bool
	Caller  Seen
	conn    Conn
	binding *identity.Binding
	// callerMu guards the caller named once for callerBinding.
	callerMu      sync.Mutex
	callerBinding *identity.Binding
	caller        RequestCaller
	message       *receivedMessage
	ctx           context.Context
	cancel        context.CancelFunc
	stop          func() bool
	limit         uint32
	mu            sync.Mutex
	closed        bool
	replyOnce     sync.Once
	replyErr      error
	watchOnce     sync.Once
	watchDone     chan struct{}
	watchErr      error
	waitCtx       context.Context
	waitCancel    context.CancelFunc
	watchStopping atomic.Bool
	park          *parkedFramedCall
	receivedAt    time.Time
	// ended is when ctx ended, in Unix nanoseconds, once watchOverrun runs.
	ended atomic.Int64
	// timeoutMs is the caller's timeout_ms, read once from the request;
	// hasTimeout is false when it carries none.
	timeoutMs  int64
	hasTimeout bool
	// overrunTimer marks the call ended at its caller's timeout_ms.
	overrunTimer *time.Timer
	// overrunStop stops watching the context the call ran under first.
	overrunStop func() bool
	// release ends this request's count in the endpoint's RequestTable.
	release func()
	// place is the host's place this call claimed, if the host has one.
	place *Place
	// need is what the endpoint requires of its caller, checked again
	// before a request that waited is dispatched.
	need identity.Need
}

// KeepRequest hands the count of a large request to the operation that keeps
// its content past Close. Call it before Close, and call release once when the
// content is dropped. Without KeepRequest, Close ends the count. A request
// that was never counted returns a release that does nothing.
func (k *FramedCall) KeepRequest() (release func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	release, k.release = k.release, nil
	if release == nil {
		return func() {}
	}
	return release
}

// WaitContext ends when the caller closes, sends unexpected trailing bytes,
// or the call's existing deadline/context ends. Use it for observation waits;
// accepted durable work retains its independent execution lifetime.
// Framed calls carry one request per connection. This method and Reply share
// one reader for the final EOF so a waiting handler cannot steal reply drainage.
func (k *FramedCall) WaitContext() context.Context {
	k.watchOnce.Do(func() {
		k.initWait()
		k.startWaitWatch()
	})
	return k.waitCtx
}

func (k *FramedCall) startWaitWatch() {
	k.watchDone = make(chan struct{})
	go func() {
		if k.message != nil {
			select {
			case <-k.message.done:
			case <-k.ctx.Done():
			}
			k.waitCancel()
		} else {
			if k.park != nil {
				k.watchErr = waitParkedPeer(k.conn)
			} else {
				k.watchErr = waitFrameEOF(k.conn)
			}
			if !k.watchStopping.Load() || !os.IsTimeout(k.watchErr) {
				k.waitCancel()
			}
		}
		close(k.watchDone)
	}()
}

// SessionDone closes when the authenticated physical session ends. It is nil
// for a single-exchange call. A reply ends this call's WaitContext while the
// physical session remains available for later calls.
func (k *FramedCall) SessionDone() <-chan struct{} {
	if k != nil {
		switch c := k.conn.(type) {
		case *sessionCall:
			return c.s.done
		case *channelCall:
			return c.sessionDone()
		}
	}
	return nil
}

func (k *FramedCall) initWait() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.waitCtx, k.waitCancel = context.WithCancel(k.ctx)
	k.waitCtx = context.WithValue(k.waitCtx, declaredWaitKey, k)
	k.waitCtx = context.WithValue(k.waitCtx, callwait.Key{}, callwait.Charged(k))
	context.AfterFunc(k.waitCtx, func() { k.ended.CompareAndSwap(0, time.Now().UnixNano()) })
}

// End the observation phase before writing the reply. Go's Windows os.File
// shares pipe offset bookkeeping across Read and Write, so a pending EOF read
// must finish before reply I/O starts. Existing deadline cancellation supplies
// the barrier; the original call deadline is restored before the write.
func (k *FramedCall) finishWatching() error {
	k.watchOnce.Do(func() {
		k.initWait()
		if k.park != nil {
			k.startWaitWatch()
		}
	})
	if k.message != nil {
		return k.ctx.Err()
	}
	if k.watchDone == nil {
		return nil
	}
	k.watchStopping.Store(true)
	d := k.conn.(interface{ SetDeadline(time.Time) error })
	if err := d.SetDeadline(time.Now()); err != nil {
		if k.ctx.Err() != nil {
			// An aborted session exchange keeps its slot until the handler's Close (IPC-A11).
			<-k.watchDone
			return k.ctx.Err()
		}
		k.Close()
		<-k.watchDone
		return err
	}
	<-k.watchDone
	if k.park == nil {
		deadline, _ := k.ctx.Deadline()
		if err := d.SetDeadline(deadline); err != nil {
			return err
		}
	}
	if os.IsTimeout(k.watchErr) {
		return k.ctx.Err()
	}
	if k.watchErr == nil {
		return io.ErrClosedPipe
	}
	return k.watchErr
}

func ReceiveFramed(parent context.Context, c Conn, need identity.Need, maxFrame uint32) (*FramedCall, error) {
	// The call runs until the caller's deadline, its close or the
	// receiver's shutdown; only stalled I/O ends it otherwise.
	ctx, cancel := context.WithCancel(parent)
	idle := IOIdle()
	k := &FramedCall{conn: c, ctx: ctx, cancel: cancel, limit: frameLimit(maxFrame), need: need}
	// Close and binding checks serialize: Unix Conn.Close also releases binding.
	k.mu.Lock()
	k.stop = context.AfterFunc(ctx, func() { k.abort(nil) })
	k.mu.Unlock()
	canRefuse := false
	fail := func(err error) (*FramedCall, error) {
		result := frameError(ctx, err)
		if canRefuse && ctx.Err() == nil && errors.Is(result, identity.ErrNotProven) {
			if refuser, ok := c.(interface{ refuseProof(error) error }); ok {
				//unchecked: the receiver reports the original proof failure; a failed control write leaves the caller with a transport failure
				refuser.refuseProof(result)
			} else {
				//unchecked: the receiver reports the original proof failure; a failed control write leaves the caller with a transport failure
				sendProofRefusal(c, result)
			}
		}
		k.Close()
		return nil, result
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if receiver, ok := c.(messageReceiver); ok {
		canRefuse = true
		message, err := receiver.receiveMessage(ctx, k.limit)
		keepBinding := false
		defer func() {
			if !keepBinding && message.binding != nil {
				//unchecked: best-effort release of a binding we are discarding on an error path already reported via fail()
				message.binding.Close()
			}
		}()
		if err != nil {
			return fail(err)
		}
		if uint64(len(message.frame)) > uint64(k.limit) {
			return fail(ErrFrameTooLarge)
		}
		if message.binding == nil {
			return fail(identity.ErrNoBinding)
		}
		if message.reply == nil || message.done == nil {
			return fail(errMessageLifetime)
		}
		if err := message.binding.Check(need); err != nil {
			return fail(err)
		}
		k.mu.Lock()
		if k.closed {
			k.mu.Unlock()
			return fail(context.Canceled)
		}
		k.binding = message.binding
		k.message = &message
		keepBinding = true
		k.Caller = SeenBy(message.binding, nil)
		k.Frame = append([]byte(nil), message.frame...)
		k.mu.Unlock()
		k.timeoutMs, k.hasTimeout = frameTimeoutMs(k.Frame)
		if err := k.waitForPlace(parent, c, k.callerOf(message.binding), k.Frame); err != nil {
			return fail(err)
		}
		if err := k.recheckAdmission(); err != nil {
			return k.notDispatched(k.Frame, err)
		}
		k.watchOverrun()
		select {
		case <-message.done:
			return fail(io.ErrClosedPipe)
		default:
		}
		go func() {
			select {
			case <-message.done:
				//unchecked: best-effort teardown triggered by peer completion, no caller left to report a close failure to
				k.Close()
			case <-ctx.Done():
			}
		}()
		return k, nil
	}
	d, ok := c.(interface{ SetDeadline(time.Time) error })
	if !ok {
		return fail(ErrFrameDeadline)
	}
	in := idleReader{r: c, d: d, idle: idle}
	var h [4]byte
	if _, err := io.ReadFull(in, h[:]); err != nil {
		return fail(err)
	}
	canRefuse = true
	n := binary.BigEndian.Uint32(h[:])
	if n == sessionHello || n == channelOpen {
		// A hello to a connection served once: say so, with no capabilities,
		// and read the one exchange's plain header (IPC-S6).
		if err := writeUint32(c, sessionUnsupported|helloAnswered); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(in, h[:]); err != nil {
			return fail(err)
		}
		if n = binary.BigEndian.Uint32(h[:]); n&sessionFlag != 0 {
			return fail(ErrSessionProtocol)
		}
	} else if n&sessionFlag != 0 && n != sessionClosing {
		// A session request to a connection served once: say so, and serve
		// this one exchange (FRAMING.md "Sessions").
		if err := writeUint32(c, sessionUnsupported); err != nil {
			return fail(err)
		}
		n &= lengthMask
	}
	var stated uint32
	var table *RequestTable
	if sizer, ok := c.(requestSizer); ok {
		stated, table = sizer.requestSize()
	}
	if stated == 0 && n > k.limit {
		return fail(ErrFrameTooLarge)
	}
	// Windows requires a read before Bind. Check identity before body allocation.
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return fail(context.Canceled)
	}
	b, err := c.Bind()
	if err == nil {
		k.binding = b
		// A connection with one client names its caller once; a connection
		// carrying messages of several callers names each by its binding.
		if cc, ok := c.(interface{ connectionCaller() RequestCaller }); ok {
			k.callerMu.Lock()
			k.callerBinding, k.caller = b, cc.connectionCaller()
			k.callerMu.Unlock()
		}
		if ch, ok := c.(*channelCall); ok {
			err = ch.c.check(b, need)
		} else {
			err = b.Check(need)
		}
	}
	if err == nil {
		if ch, ok := c.(*channelCall); ok {
			k.Caller = ch.c.seen()
		} else {
			k.Caller = SeenBy(b, nil)
		}
	}
	k.mu.Unlock()
	if err != nil {
		return fail(err)
	}
	// One caller reads at most CallerShare requests at once; this one waits,
	// unread, for its turn. The idle clock starts with its first read.
	caller := k.callerOf(b)
	if ch, ok := c.(*channelCall); ok && ch.c.full.Load() {
		k.logBusy(caller, "channel_full")
		//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
		k.refuseRequest(n, ErrRequestBusy)
		k.Close()
		ch.c.retire()
		return nil, ErrRequestBusy
	}
	unread := func() {}
	if newConnection(c) {
		// A connection waiting unread is charged to its caller until its
		// read starts. A caller with no room, or with a wait waiting for
		// room, is full: its new connection is refused busy, unread, and its
		// caller sends it again.
		release, ok := heldBytes.chargeNew(caller)
		if !ok {
			heldBytes.logFull(caller)
			k.logBusy(caller, "caller_full")
			//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
			k.refuseRequest(n, ErrRequestBusy)
			k.Close()
			return nil, ErrRequestBusy
		}
		unread = release
	}
	leave, err := requestReading.enter(ctx, caller)
	unread()
	if err != nil {
		return fail(err)
	}
	defer leave()
	var frame []byte
	if stated != 0 && n > DefaultMaxFrame {
		if err := k.countRequest(n, stated, table); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return fail(err)
			}
			//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
			k.refuseRequest(n, err)
			k.Close()
			return nil, err
		}
		frame, err = readGrowing(in, n)
	} else {
		frame, err = readFrameBody(in, n, max(k.limit, stated))
	}
	if err != nil {
		return fail(err)
	}
	// The request is whole: the handler's time is the caller's.
	if err := d.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	k.receivedAt = time.Now()
	k.timeoutMs, k.hasTimeout = frameTimeoutMs(frame)
	// A session may cross its binding-age limit between the final Read and
	// admission of the decoded frame. Refuse that request before dispatch.
	if current, ok := c.(interface{ requestValid() error }); ok {
		if err := current.requestValid(); err != nil {
			return fail(err)
		}
	}
	if k.linuxUnixPeer() {
		if err := k.Recheck(); err != nil {
			return fail(err)
		}
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	// The host's place is taken only now: a request still arriving holds
	// none, and CallerShare bounds one caller's reads. A full host keeps the
	// whole request in its line.
	if err := k.waitForPlace(parent, c, k.callerOf(b), frame); err != nil {
		return fail(err)
	}
	// A request may wait in the line past its session's binding age, its
	// caller's need or a change of its caller's process: all are checked
	// again before dispatch.
	if err := k.recheckAdmission(); err != nil {
		return k.notDispatched(frame, err)
	}
	k.Frame = frame
	k.watchOverrun()
	return k, nil
}

// countRequest admits n declared bytes for the bound caller, before any of
// them is read or allocated for.
func (k *FramedCall) countRequest(n, stated uint32, table *RequestTable) error {
	if n > stated {
		return ErrFrameTooLarge
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return net.ErrClosed
	}
	release, err := table.Take(k.callerOf(k.binding), int64(n))
	k.release = release
	return err
}

// Weigh raises this request's count to weight, the memory its endpoint expects
// to use for it. Call it once, before the frame is decoded. A request of up to
// DefaultMaxFrame is counted only above smallRequestWeight. A weight over the
// caller's whole share returns ErrFrameTooLarge, and one that does not fit now
// ErrRequestBusy; the caller then has its refusal, the call is closed, and no
// handler may run. An endpoint without a RequestTable counts nothing.
func (k *FramedCall) Weigh(weight int64) error {
	sizer, ok := k.conn.(requestSizer)
	if !ok {
		return nil
	}
	_, table := sizer.requestSize()
	if table == nil || len(k.Frame) <= int(DefaultMaxFrame) && weight <= smallRequestWeight {
		return nil
	}
	err := k.raiseCount(table, weight)
	if err == nil || errors.Is(err, net.ErrClosed) {
		return err
	}
	//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
	k.refuseRequest(0, err)
	k.Close()
	return err
}

func (k *FramedCall) raiseCount(table *RequestTable, weight int64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return net.ErrClosed
	}
	if weight > table.perCaller {
		return ErrFrameTooLarge
	}
	counted := int64(0)
	if k.release != nil && len(k.Frame) > int(DefaultMaxFrame) {
		counted = int64(len(k.Frame))
	}
	if weight <= counted {
		return nil
	}
	more, err := table.take(k.callerOf(k.binding), weight-counted)
	if err != nil {
		return err
	}
	if first := k.release; first != nil {
		k.release = func() { first(); more() }
	} else {
		k.release = more
	}
	return nil
}

// recheckAdmission checks again what admitted the request: its session's
// binding age, the caller against the endpoint's need, the caller's process
// on Linux, and the call's own end.
func (k *FramedCall) recheckAdmission() error {
	if current, ok := k.conn.(interface{ requestValid() error }); ok {
		if err := current.requestValid(); err != nil {
			return err
		}
	}
	k.mu.Lock()
	b, need := k.binding, k.need
	k.mu.Unlock()
	if b != nil {
		var err error
		if ch, ok := k.conn.(*channelCall); ok {
			err = ch.c.check(b, need)
		} else {
			err = b.Check(need)
		}
		if err != nil {
			return err
		}
		if k.linuxUnixPeer() {
			if err := k.Recheck(); err != nil {
				return err
			}
		}
	}
	return k.ctx.Err()
}

// notDispatched answers a whole request that failed its recheck as never
// dispatched, so its caller may send it again, and closes the call. A
// message call is answered unavailable, detail stopping, through its reply;
// any other is answered busy. The answer and the wait for the caller's close
// end at the stalled-I/O limit.
func (k *FramedCall) notDispatched(frame []byte, err error) (*FramedCall, error) {
	slog.Info("listen: a request failed its recheck and was not dispatched; its caller may send it again",
		"caller", k.Caller.String(), "call", k.callID(), "cause", k.recheckCause(err), "error", err)
	if k.message != nil {
		if reply, e := stoppingReply(frame); e == nil {
			//unchecked: the receiver reports the refusal; a failed reply leaves the caller with a transport failure
			k.message.reply(k.ctx, reply)
		}
	} else {
		if d, ok := k.conn.(deadliner); ok {
			//unchecked: a connection that takes no deadline is answered without one
			d.SetDeadline(time.Now().Add(IOIdle()))
		}
		//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
		k.refuseRequest(0, ErrRequestBusy)
	}
	k.Close()
	return nil, err
}

// The causes a failed recheck names in the receiver's log.
const (
	causeBindingAge    = "binding_age"
	causeCallerChanged = "caller_changed"
	causeContextEnded  = "context_ended"
)

// recheckCause names what failed in err, an error recheckAdmission returned:
// the session's binding age, the call's own context, or else the caller,
// whose process or binding no longer stands.
func (k *FramedCall) recheckCause(err error) string {
	switch {
	case errors.Is(err, errSessionExpired):
		return causeBindingAge
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return causeContextEnded
	}
	return causeCallerChanged
}

// callID is the call's id on its channel, 0 for a call on its own
// connection.
func (k *FramedCall) callID() uint32 {
	if c, ok := k.conn.(*channelCall); ok {
		return c.id
	}
	return 0
}

// logBusy writes the receiver's line for a request refused busy because the
// caller's or all callers' request bytes are full.
func (k *FramedCall) logBusy(caller RequestCaller, why string) {
	callerBytes, allBytes := heldBytes.held(caller)
	slog.Info("listen: a request was refused busy; its caller may send it again", "caller", k.Caller.String(),
		"call", k.callID(), "cause", why, "caller_bytes", callerBytes, "all_bytes", allBytes)
}

// refuseRequest tells the caller its request of n bytes was never dispatched.
func (k *FramedCall) refuseRequest(n uint32, reason error) error {
	if c, ok := k.conn.(*channelCall); ok {
		return c.refuseRequest(reason)
	}
	return sendRequestRefusal(k.conn, n, reason)
}

// Read the transport from Identity's original capture so replay and session
// wrappers cannot change the rule for the physical connection.
func (k *FramedCall) linuxUnixPeer() bool {
	peer := k.binding.Captured()
	return peer.Platform == "linux" && peer.Transport == "unix"
}

// replyRechecks reports whether Reply rechecks the binding before it writes.
// A call on a Windows pipe channel does not: the receive just rechecked the
// pinned process through the same pipe instance, which names one client
// process for its whole life, and the reply can reach that client alone.
func (k *FramedCall) replyRechecks() bool {
	_, channel := k.conn.(*channelCall)
	return !channel || k.binding == nil || k.binding.Captured().Transport != "npipe"
}

// Peer returns the typed identity after the binding's recheck, serialized with
// Close and context cancellation. Treat the returned snapshot as read-only;
// individual attributes retain their proof levels (Get or AtLeast).
func (k *FramedCall) Peer() (*identity.Peer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil, net.ErrClosed
	}
	if err := k.ctx.Err(); err != nil {
		return nil, err
	}
	return k.binding.Peer()
}

func (k *FramedCall) Recheck() error {
	_, err := k.Peer()
	return err
}

// RetainProcess derives an independently owned process pin from this call's
// actual binding. Acquire it before Close or cancellation and close the result.
// Connection/session retirement does not release the pin. Lease consumers must
// check Alive, Peer/Check and EvidenceValidUntil; Peer preserves historical
// capture semantics after exit. Transports without independent retention refuse.
func (k *FramedCall) RetainProcess() (*identity.Binding, error) {
	if k == nil {
		return nil, net.ErrClosed
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil, net.ErrClosed
	}
	if k.ctx == nil || k.binding == nil {
		return nil, identity.ErrNoBinding
	}
	if err := k.ctx.Err(); err != nil {
		return nil, err
	}
	pin, err := k.binding.RetainProcess()
	if err != nil {
		return nil, err
	}
	if err = k.ctx.Err(); err != nil {
		pin.Close()
		return nil, err
	}
	return pin, nil
}

// Reply sends one frame and waits for client EOF so Windows writes are drained.
func (k *FramedCall) Reply(frame []byte) error {
	k.replyOnce.Do(func() {
		err := k.finishWatching()
		defer k.waitCancel()
		if err != nil {
			k.replyErr = frameError(k.ctx, err)
			return
		}
		// The complete frame passed its connection check before admission.
		// An exited Linux AF_UNIX peer can receive that frame's reply on a
		// still-open socket. Every later frame is checked independently.
		if k.replyRechecks() {
			if err := k.Recheck(); err != nil && !(k.linuxUnixPeer() && errors.Is(err, identity.ErrPeerGone)) {
				if errors.Is(err, identity.ErrPeerGone) {
					slog.Info(replyAfterExit, "error", err)
				}
				k.replyErr = err
				return
			}
		} else if err := k.ctx.Err(); err != nil {
			k.replyErr = err
			return
		}
		if uint64(len(frame)) > uint64(k.limit) {
			k.replyErr = ErrFrameTooLarge
		} else if k.message != nil {
			k.replyErr = k.message.reply(k.ctx, frame)
		} else if c, ok := k.conn.(*channelCall); ok {
			k.replyErr = c.replyFrame(frame)
		} else if k.park != nil {
			k.replyErr = k.writeParkedReply(frame)
		} else {
			k.replyErr = k.writeIdle(frame)
		}
		k.replyErr = frameError(k.ctx, k.replyErr)
	})
	return k.replyErr
}

// abort ends a cancelled call's I/O. A connection that holds a listener slot
// (a session exchange) keeps that slot until the handler's own Close, so a
// cancelled call cannot free capacity while its handler still runs (IPC-A11).
func (k *FramedCall) abort(owner *parkedFramedCall) {
	k.mu.Lock()
	if k.closed || owner != k.park {
		k.mu.Unlock()
		return
	}
	if owner != nil {
		owner.interruptIO()
	}
	a, ok := k.conn.(interface{ abort() })
	if !ok && k.release != nil {
		// The handler may still hold the counted request: end the connection
		// and leave the count to its Close.
		//unchecked: best-effort teardown triggered by context cancellation, no caller left to report a close failure to
		k.conn.Close()
		k.mu.Unlock()
		return
	}
	if !ok {
		k.mu.Unlock()
		//unchecked: best-effort teardown triggered by context cancellation, no caller left to report a close failure to
		k.Close()
		return
	}
	a.abort()
	k.mu.Unlock()
}

// writeIdle writes a single exchange's reply and waits for the caller's
// close, each ending only when no byte moves for the idle limit.
func (k *FramedCall) writeIdle(frame []byte) error {
	d, ok := k.conn.(deadliner)
	if !ok {
		if err := writeFrame(k.conn, frame, k.limit); err != nil {
			return err
		}
		return waitFrameEOF(k.conn)
	}
	idle := IOIdle()
	if err := writeFrame(idleWriter{w: k.conn, d: d, idle: idle}, frame, k.limit); err != nil {
		return err
	}
	if err := d.SetDeadline(time.Now().Add(idle)); err != nil {
		return err
	}
	return waitFrameEOF(k.conn)
}

func (k *FramedCall) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil
	}
	k.closed = true
	k.reportOverrun()
	if k.park != nil {
		k.park.interruptIO()
	}
	if k.stop != nil {
		k.stop()
	}
	k.cancel()
	err := k.conn.Close()
	if k.binding != nil {
		k.binding.Close()
	}
	if k.release != nil {
		k.release()
		k.release = nil
	}
	return err
}

// callerOf is the caller of binding b, named once per call unless its
// connection named it: naming reads the program's file identity, and a
// binding's captured peer does not change.
func (k *FramedCall) callerOf(b *identity.Binding) RequestCaller {
	k.callerMu.Lock()
	defer k.callerMu.Unlock()
	if k.callerBinding != b || b == nil {
		k.callerBinding, k.caller = b, CallerOf(b.Captured())
	}
	return k.caller
}
