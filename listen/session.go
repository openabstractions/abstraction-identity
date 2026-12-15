package listen

import (
	"encoding/binary"
	"errors"
	"fmt"
	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// Sessions carry several sequential framed exchanges on one connection. See
// FRAMING.md "Sessions" for the wire rules; this file is the server half.
const (
	sessionFlag    = uint32(framing.SessionFlag)
	oneWayFlag     = uint32(framing.OneWayFlag)
	lengthMask     = uint32(framing.LengthMask)
	sessionAccept  = uint32(framing.SessionAccept)
	sessionDecline = uint32(framing.SessionDecline)
	// sessionUnsupported answers a session request on a connection that is
	// served once; the client need not ask this endpoint again for a while.
	sessionUnsupported = uint32(framing.SessionUnsupported)
	sessionClosing     = uint32(framing.ControlClosing)
	// sessionHello opens a session and asks for the server's capabilities
	// (IPC-S6). Its length bits are the ceiling, which no session request
	// declares: a server that predates it answers as to a request it refuses
	// as too large, and dispatches nothing.
	sessionHello = uint32(framing.SessionHello)
	// helloAnswered marks an answer to sessionHello; the bits below it carry
	// the server's capabilities.
	helloAnswered  = uint32(framing.HelloAnswered)
	capabilityMask = uint32(framing.HelloCapabilities)
	// CapabilityTimeout says the server's dispatchers read the request
	// envelope's timeout_ms (IPC-A1).
	CapabilityTimeout = uint32(framing.CapabilityTimeout)
)

// DefaultSessionIdle is how long a server session waits for its next request.
const DefaultSessionIdle = 30 * time.Second

// DefaultSessionMaxAge bounds reuse of a receiver-owned binding. In
// particular, a Windows code verdict may be stale after five minutes.
const DefaultSessionMaxAge = 5 * time.Minute

// DefaultMaxSessions bounds the connections one listener holds in session mode.
const DefaultMaxSessions = 64

// ErrSessionProtocol is a peer breaking the session rules; the connection ends.
var ErrSessionProtocol = errors.New("listen: session protocol violation")

var errSessionExpired = errors.New("listen: session binding expired")

// SessionOptions bound a session listener. Zero values select the defaults.
type SessionOptions struct {
	// Idle is how long a session waits for its next request before the
	// server retires it with the closing marker.
	Idle time.Duration
	// MaxAge is the longest a connection binding can serve new requests.
	// Zero selects five minutes; larger values are capped at five minutes.
	MaxAge time.Duration
	// MaxSessions bounds connections held in session mode, active or idle.
	// When it is reached an idle session is retired; with none idle, a new
	// connection is declined and serves one exchange.
	MaxSessions int
	// FirstRequest bounds how long a new connection may take to send its
	// first header. Each connection waiting to send it is charged to its
	// caller.
	FirstRequest time.Duration
	// Capabilities are what this listener's dispatchers read beyond the base
	// envelope, answered to a client's session hello.
	// CapabilityTimeout is always answered unless PlainFrames is set.
	Capabilities uint32
	// PlainFrames marks a listener whose frames go somewhere that does not
	// read timeout_ms, such as a relay that forwards them unchanged. Every
	// other listener's frames go to a generated dispatcher, which reads it.
	PlainFrames bool
	// MaxRequest is the largest request this endpoint accepts, stated to
	// every client that opens with a hello or a channel. It is rounded down
	// to a power of two and bounded by MaxRequestFrame. Zero, or a size not
	// above DefaultMaxFrame, states nothing: requests keep the receiver's
	// own maximum.
	MaxRequest uint32
	// Requests counts requests above DefaultMaxFrame. Endpoints of one
	// process pass the same table. Nil gives this listener its own.
	Requests        *RequestTable
	localParkedWait bool
}

// Sessions wraps a framed listener so a client may keep a connection for
// several sequential exchanges. Each exchange is returned by Accept as its own
// Conn, and ReceiveFramed, Reply and Close work on it unchanged. Bind returns a
// shared view of the connection's one binding; ReceiveFramed checks the need
// against it, and it rechecks the peer, for every exchange. A connection whose
// first byte does not open a session (a single-exchange framed client, or any
// other protocol) is returned once, unchanged, with that byte replayed.
func Sessions(l Listener, opts SessionOptions) Listener {
	// Advertise parking only for the native kept-session registration.
	opts.Capabilities &^= capabilityParkedWait | capabilityRequestMask
	if !opts.PlainFrames {
		opts.Capabilities |= CapabilityTimeout
	}
	if stated := requestCapability(opts.MaxRequest); stated != 0 {
		opts.Capabilities |= stated
		if opts.Requests == nil {
			opts.Requests = NewRequestTable()
		}
	}
	if opts.Idle <= 0 {
		opts.Idle = DefaultSessionIdle
	}
	if opts.MaxAge <= 0 || opts.MaxAge > DefaultSessionMaxAge {
		opts.MaxAge = DefaultSessionMaxAge
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = DefaultMaxSessions
	}
	if opts.FirstRequest <= 0 {
		opts.FirstRequest = IOIdle()
	}
	s := &sessionListener{inner: l, opts: opts, calls: make(chan Conn), done: make(chan struct{}), acceptDone: make(chan struct{}), pending: map[*pendingSessionConn]struct{}{}, sessions: map[*session]struct{}{}}
	s.unknown = fmt.Sprintf("listener:%p", s)
	go s.acceptLoop()
	return s
}

type deadlineConn interface {
	Conn
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
}

type sessionListener struct {
	inner Listener
	opts  SessionOptions
	// unknown names this listener's room for callers that cannot be named.
	unknown    string
	calls      chan Conn
	done       chan struct{}
	acceptDone chan struct{}
	once       sync.Once
	mu         sync.Mutex
	err        error
	pending    map[*pendingSessionConn]struct{}
	sessions   map[*session]struct{}
}

type pendingSessionConn struct {
	conn   Conn
	done   chan struct{}
	mu     sync.Mutex
	owned  bool
	closed bool
	// refusal is a full caller's count, held until the connection closes:
	// it is read only to be answered busy.
	refusal func()
}

func (p *pendingSessionConn) release() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.owned = false
	return true
}

func (p *pendingSessionConn) interrupt() {
	p.mu.Lock()
	if !p.owned || p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	//unchecked: best-effort interrupt of a first-header read after shutdown
	p.conn.Close()
}

func (l *sessionListener) acceptLoop() {
	defer close(l.acceptDone)
	backoff := time.Duration(0)
	for {
		c, err := l.inner.Accept()
		if err != nil && !acceptEnds(err) {
			// A client that left between connect and accept, or a
			// short-lived resource limit, costs one accept and no more.
			select {
			case <-l.done:
				err = net.ErrClosed
			default:
				backoff = acceptBackoff(backoff)
				log.Printf("listen: accept failed, retrying in %v: %v", backoff, err)
				t := time.NewTimer(backoff)
				select {
				case <-t.C:
					continue
				case <-l.done:
					t.Stop()
					err = net.ErrClosed
				}
			}
		}
		if err != nil {
			l.mu.Lock()
			if l.err == nil {
				l.err = err
			}
			l.mu.Unlock()
			//unchecked: best-effort shutdown after the accept loop's own error is already recorded above
			l.shutdown()
			return
		}
		backoff = 0
		l.mu.Lock()
		select {
		case <-l.done:
			l.mu.Unlock()
			//unchecked: best-effort close of a connection accepted during shutdown
			c.Close()
			return
		default:
		}
		// A connection before its first byte is charged to its caller
		// (prepare), so no count shared by all callers bounds them here.
		p := &pendingSessionConn{conn: c, done: make(chan struct{}), owned: true}
		l.pending[p] = struct{}{}
		l.mu.Unlock()
		go l.serve(p)
	}
}

// Accept retry backoff bounds.
const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// acceptEnds reports whether an inner Accept error ends the listener. The
// inner listeners report a closed or unusable endpoint as net.ErrClosed: the
// pipe listener marks itself closed when it cannot make its next instance.
// Every other error belongs to one connection attempt or a passing resource
// limit.
func acceptEnds(err error) bool {
	return errors.Is(err, net.ErrClosed)
}

func acceptBackoff(d time.Duration) time.Duration {
	if d < acceptBackoffMin {
		return acceptBackoffMin
	}
	return min(2*d, acceptBackoffMax)
}

func (l *sessionListener) Accept() (Conn, error) {
	select {
	case c := <-l.calls:
		return c, nil
	case <-l.done:
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.err != nil && !errors.Is(l.err, net.ErrClosed) {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

func (l *sessionListener) Close() error {
	err := l.shutdown()
	<-l.acceptDone
	l.mu.Lock()
	pending := make([]*pendingSessionConn, 0, len(l.pending))
	for p := range l.pending {
		pending = append(pending, p)
	}
	l.mu.Unlock()
	for _, p := range pending {
		<-p.done
	}
	l.mu.Lock()
	sessions := make([]*session, 0, len(l.sessions))
	for s := range l.sessions {
		sessions = append(sessions, s)
	}
	l.mu.Unlock()
	for _, s := range sessions {
		s.mu.Lock()
		handoff, channel := s.handoffDone, s.channel
		s.mu.Unlock()
		if channel != nil {
			// A channel's reader stops at shutdown; its dispatched calls
			// end with their handlers, which the host owns.
			<-channel.gone
			continue
		}
		if handoff != nil {
			<-handoff
		}
		s.mu.Lock()
		active := s.active
		completed := false
		if active {
			select {
			case <-s.callDone:
				completed = true
			default:
			}
		}
		s.mu.Unlock()
		if !active || completed {
			<-s.done
		}
	}
	return err
}

// shutdown starts teardown without waiting. The accept loop uses it on its own
// error; public Close waits for the resources it owns to finish releasing.
func (l *sessionListener) shutdown() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.inner.Close()
		l.mu.Lock()
		pending := make([]*pendingSessionConn, 0, len(l.pending))
		for p := range l.pending {
			pending = append(pending, p)
		}
		for s := range l.sessions {
			s.retire()
		}
		l.mu.Unlock()
		for _, p := range pending {
			p.interrupt()
		}
	})
	return err
}

// deliver hands one Conn to Accept, or closes it once the listener is closed.
func (l *sessionListener) deliver(c Conn) bool {
	select {
	case <-l.done:
		if _, active := c.(*sessionCall); !active {
			//unchecked: best-effort close of a connection after listener shutdown
			c.Close()
		}
		return false
	default:
	}
	select {
	case l.calls <- c:
		return true
	case <-l.done:
		if _, active := c.(*sessionCall); !active {
			//unchecked: best-effort close of a connection that cannot be delivered because the listener is already closed
			c.Close()
		}
		return false
	}
}

func (l *sessionListener) serve(p *pendingSessionConn) {
	s, header := l.prepare(p)
	if s != nil {
		s.run(header)
	}
}

func (l *sessionListener) prepare(p *pendingSessionConn) (*session, uint32) {
	defer func() {
		l.mu.Lock()
		delete(l.pending, p)
		l.mu.Unlock()
		close(p.done)
	}()
	c := p.conn
	if _, ok := c.(messageReceiver); ok {
		if p.release() {
			l.deliver(c)
		}
		return nil, 0
	}
	// A connection unread before its first byte is charged to its caller
	// until the byte arrives. A caller with no room, or with a wait waiting
	// for room, is full: its connection is answered busy, and only its own
	// connections are turned away.
	// A caller that cannot be named is charged to this listener's unknown
	// caller, so only unknown callers of this listener are turned away.
	caller, named := acceptCaller(c)
	if !named {
		caller = RequestCaller{kind: "unknown", account: l.unknown}
	}
	unread, ok := heldBytes.chargeNew(caller)
	if !ok {
		heldBytes.logFull(caller)
		// A full caller's connection is read to be answered busy where its
		// request or channel is admitted; past CallerShare of those at
		// once it is closed unread.
		refusal, counted := heldBytes.chargeRefusal(caller)
		if !counted {
			//unchecked: best-effort close of a full caller's unread connection
			c.Close()
			return nil, 0
		}
		unread, p.refusal = func() {}, refusal
	}
	// A refusal count still held when prepare returns is released here; a
	// delivered connection or a session takes it and releases it at its end.
	defer func() {
		if p.refusal != nil {
			p.refusal()
		}
	}()
	header, pc, ok := l.firstHeader(p)
	unread()
	if !ok {
		return nil, 0
	}
	s := &session{l: l, pc: pc, done: make(chan struct{})}
	if named {
		s.accepted = &caller
	}
	l.mu.Lock()
	admitted := len(l.sessions) < l.opts.MaxSessions
	// A full caller's session takes no other caller's idle session.
	if !admitted && p.refusal == nil {
		for other := range l.sessions {
			if other.evict() {
				admitted = true
				break
			}
		}
	}
	select {
	case <-l.done:
		admitted = false
	default:
	}
	if admitted {
		l.sessions[s] = struct{}{}
	}
	l.mu.Unlock()
	if !admitted {
		// Declined: one exchange, served as a single-exchange connection.
		// After a hello the client sends that exchange's plain header next.
		answer := sessionDecline
		if header == sessionHello || header == channelOpen {
			answer = helloAnswered | l.opts.Capabilities&capabilityMask
		}
		if err := writeUint32(pc, answer); err != nil {
			//unchecked: best-effort cleanup on an error path that already returns after this write failure
			pc.Close()
			return nil, 0
		}
		//unchecked: SetDeadline's only failure mode is an already-broken connection, which the delivered replayConn's own Read/Write will surface
		pc.SetDeadline(time.Time{})
		var prefix []byte
		if header != sessionHello && header != channelOpen {
			var plain [4]byte
			binary.BigEndian.PutUint32(plain[:], header&lengthMask)
			prefix = plain[:]
		}
		if p.release() {
			conn := &replayConn{deadlineConn: pc, table: l.opts.Requests, prefix: prefix, onClose: p.takeRefusal()}
			if prefix == nil {
				// This client read the capabilities in the answer.
				conn.stated = statedRequest(l.opts.Capabilities)
			}
			l.deliver(conn)
		}
		return nil, 0
	}
	p.release()
	s.refusal = p.takeRefusal()
	return s, header
}

// takeRefusal hands the connection's refusal count to whatever now owns
// the connection; it is nil when the caller had room.
func (p *pendingSessionConn) takeRefusal() func() {
	r := p.refusal
	p.refusal = nil
	return r
}

// firstHeader reads a new connection's first session header. A connection that
// does not open a session is delivered unchanged and reported not ok, as is
// one that failed or closed.
func (l *sessionListener) firstHeader(p *pendingSessionConn) (uint32, deadlineConn, bool) {
	c := p.conn
	pc, ok := c.(deadlineConn)
	if !ok {
		if p.release() {
			l.deliver(c)
		}
		return 0, nil, false
	}
	var h [4]byte
	if err := pc.SetDeadline(time.Now().Add(l.opts.FirstRequest)); err != nil {
		//unchecked: best-effort cleanup on an error path that already returns after this SetDeadline failure
		pc.Close()
		return 0, nil, false
	}
	if _, err := io.ReadFull(pc, h[:1]); err != nil {
		//unchecked: best-effort cleanup on an error path that already returns after this read failure
		pc.Close()
		return 0, nil, false
	}
	if h[0]&0x80 == 0 {
		// Not a session: this connection is served exactly as before.
		//unchecked: SetDeadline's only failure mode is an already-broken connection, which the delivered replayConn's own Read/Write will surface
		pc.SetDeadline(time.Time{})
		if p.release() {
			l.deliver(&replayConn{deadlineConn: pc, table: l.opts.Requests, prefix: []byte{h[0]}, onClose: p.takeRefusal()})
		}
		return 0, nil, false
	}
	if _, err := io.ReadFull(pc, h[1:]); err != nil {
		//unchecked: best-effort cleanup on an error path that already returns after this read failure
		pc.Close()
		return 0, nil, false
	}
	header := binary.BigEndian.Uint32(h[:])
	if header == sessionClosing {
		//unchecked: best-effort cleanup on a path that already returns after the peer's closing marker
		pc.Close()
		return 0, nil, false
	}
	return header, pc, true
}

// replayConn returns bytes the listener already read before reading on.
type replayConn struct {
	deadlineConn
	// onClose releases a full caller's refusal count, once.
	onClose   func()
	closeOnce sync.Once
	// stated is the request size the client was told, zero when this
	// connection answered nothing. table counts its requests.
	stated uint32
	table  *RequestTable
	mu     sync.Mutex
	prefix []byte
}

func (c *replayConn) Close() error {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.deadlineConn.Close()
}

func (c *replayConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.deadlineConn.Read(p)
}

type session struct {
	l            *sessionListener
	pc           deadlineConn
	binding      *identity.Binding
	bindErr      error
	capabilities uint32
	expires      time.Time
	mu           sync.Mutex
	idle         bool
	active       bool
	callDone     chan struct{}
	handoffDone  chan struct{}
	retiring     bool
	// rebindAfterCall retires the session after its first exchange, because
	// its peer's code check could not be performed.
	rebindAfterCall bool
	// fresh is a session a hello opened that has not read its first
	// request header: admission never evicts it, as it never evicts a
	// session busy with its first request.
	fresh bool
	done  chan struct{}
	// channel is set when the client opened a channel (session_calls.go).
	channel *channelSession
	// accepted is the caller named when the connection was accepted;
	// connectionCaller names one from the binding when it is nil.
	accepted   *RequestCaller
	callerOnce sync.Once
	caller     RequestCaller
	// refusal is a full caller's count, released when the session ends.
	refusal func()
}

// connectionCaller is the caller every call on this connection is charged
// to: its process is the one client of the connection, named once.
func (s *session) connectionCaller() RequestCaller {
	s.callerOnce.Do(func() {
		switch {
		// An elevated client whose token could not be read at accept is
		// named by its binding, which knows the account.
		case s.accepted != nil && (s.accepted.account != "" || s.binding == nil):
			s.caller = *s.accepted
		case s.binding != nil:
			s.caller = CallerOf(s.binding.Captured())
		}
	})
	return s.caller
}

func (c *sessionCall) connectionCaller() RequestCaller { return c.s.connectionCaller() }

func (s *session) expired() bool {
	return !s.expires.IsZero() && !time.Now().Before(s.expires)
}

func sessionDeadline(boundAt time.Time, maxAge time.Duration, evidenceUntil time.Time) time.Time {
	deadline := boundAt.Add(maxAge)
	if !evidenceUntil.IsZero() && evidenceUntil.Before(deadline) {
		deadline = evidenceUntil
	}
	return deadline
}

// retire asks an idle session to end with the closing marker, or an active one
// to end after its current exchange. It reports whether the session was idle.
func (s *session) retire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retiring = true
	if s.channel != nil {
		// The channel's reader stops and writes the closing marker;
		// dispatched calls still reply. It was idle with none in flight.
		//unchecked: best-effort interrupt of a blocked read; a failure here means the connection is already broken and the read has already returned
		s.pc.SetReadDeadline(time.Now())
		return s.channel.inFlight() == 0
	}
	if s.idle {
		//unchecked: best-effort interrupt of a blocked idle read; a failure here means the connection is already broken and the read has already returned
		s.pc.SetReadDeadline(time.Now())
		return true
	}
	return false
}

// evict is retire for admitting a new session. A fresh session is kept, and
// so is a channel with calls in flight: retiring it would free no slot, and
// any local process could churn every busy channel by connecting.
func (s *session) evict() bool {
	s.mu.Lock()
	fresh, channel := s.fresh, s.channel
	s.mu.Unlock()
	if fresh || channel != nil && channel.inFlight() > 0 {
		return false
	}
	return s.retire()
}

func (s *session) isRetiring() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expired() {
		s.retiring = true
	}
	return s.retiring
}

func (s *session) run(header uint32) {
	defer func() {
		if s.binding != nil {
			//unchecked: best-effort release in a deferred teardown with no caller left to report a close failure to
			s.binding.Close()
		}
		//unchecked: best-effort close in a deferred teardown with no caller left to report a close failure to
		s.pc.Close()
		s.l.mu.Lock()
		delete(s.l.sessions, s)
		s.l.mu.Unlock()
		if s.done != nil {
			close(s.done)
		}
		if s.refusal != nil {
			s.refusal()
		}
	}()
	answer := sessionAccept
	if header == sessionHello {
		s.capabilities = s.l.opts.Capabilities & capabilityMask
		if s.l.opts.localParkedWait {
			s.capabilities |= capabilityParkedWait
		}
		answer = sessionAccept | helloAnswered | s.capabilities
	} else if header == channelOpen {
		s.mu.Lock()
		s.pc = channelIO(s.pc)
		s.channel = newChannelSession(s)
		s.mu.Unlock()
		// Parked waits belong to a dedicated kept session (OpenSession).
		s.capabilities = s.l.opts.Capabilities & capabilityMask
		answer = sessionAccept | helloAnswered | s.capabilities
	}
	// The session's age counts from its acknowledgement at the latest: the
	// caller may send as soon as it reads it, whatever the binding takes.
	acknowledged := time.Now()
	if err := writeUint32(s.pc, answer); err != nil {
		return
	}
	s.binding, s.bindErr = s.pc.Bind()
	boundAt, evidenceUntil := acknowledged, time.Time{}
	if s.binding != nil {
		if at := s.binding.BoundAt(); at.Before(boundAt) {
			boundAt = at
		}
		evidenceUntil = s.binding.EvidenceValidUntil()
	}
	s.expires = sessionDeadline(boundAt, s.l.opts.MaxAge, evidenceUntil)
	if s.binding != nil {
		if peer, err := s.binding.Peer(); err == nil && peer.CodeUnavailable() {
			// A code check that could not be performed serves one exchange;
			// the client's next call binds again on a new session.
			s.rebindAfterCall = true
		}
	}
	if header == channelOpen {
		// An open channel is charged to its caller while it is open. On a
		// channel whose caller had no room, each call is answered busy and
		// the channel retires.
		if s.binding != nil {
			caller := s.connectionCaller()
			if release, ok := heldBytes.chargeNew(caller); ok {
				defer release()
			} else {
				heldBytes.logFull(caller)
				s.channel.full.Store(true)
			}
		}
		s.runChannel()
		return
	}
	if header == sessionHello {
		// The hello carried no request: the first one follows as on an idle
		// session.
		s.mu.Lock()
		s.fresh = true
		next, ok := s.awaitHeader(s.l.opts.FirstRequest)
		s.mu.Lock()
		s.fresh = false
		s.mu.Unlock()
		if !ok {
			return
		}
		header = next
	}
	for {
		if header&sessionFlag == 0 || header == sessionClosing {
			return
		}
		call := &sessionCall{s: s, remaining: header & lengthMask, oneWay: header&oneWayFlag != 0, done: make(chan struct{})}
		binary.BigEndian.PutUint32(call.header[:], header&lengthMask)
		handoff := make(chan struct{})
		s.l.mu.Lock()
		select {
		case <-s.l.done:
			s.l.mu.Unlock()
			return
		default:
		}
		s.mu.Lock()
		s.callDone = call.done
		s.handoffDone = handoff
		s.mu.Unlock()
		s.l.mu.Unlock()
		delivered := s.l.deliver(call)
		s.mu.Lock()
		s.active = delivered
		s.handoffDone = nil
		s.mu.Unlock()
		close(handoff)
		if !delivered {
			return
		}
		<-call.done
		s.mu.Lock()
		s.active = false
		s.callDone = nil
		s.mu.Unlock()
		if call.broken || !call.continued {
			return
		}
		s.mu.Lock()
		if s.expired() || s.rebindAfterCall {
			s.retiring = true
		}
		if s.retiring {
			s.mu.Unlock()
			// The client was told it may send again; tell it not to.
			//unchecked: this run() goroutine returns unconditionally next regardless of the deadline/write outcome, so checking would not change behavior
			s.pc.SetDeadline(time.Now().Add(IOIdle()))
			//unchecked: best-effort closing-marker write; the return below is unconditional either way, and a failed write leaves the deferred pc.Close() to end the connection
			writeUint32(s.pc, sessionClosing)
			return
		}
		next, ok := s.awaitHeader(s.l.opts.Idle)
		if !ok {
			return
		}
		header = next
	}
}

// awaitHeader waits up to idle, and never past the binding's expiry, for the
// next request header of a session that is not retiring. The caller holds
// s.mu, which awaitHeader releases.
func (s *session) awaitHeader(idle time.Duration) (uint32, bool) {
	s.idle = true
	deadline := time.Now().Add(idle)
	if s.expires.Before(deadline) {
		deadline = s.expires
	}
	if err := s.pc.SetDeadline(deadline); err != nil {
		s.idle = false
		s.retiring = true
		s.mu.Unlock()
		return 0, false
	}
	s.mu.Unlock()
	return s.nextHeader()
}

// nextHeader moves an idle session back to active under the same lock retire
// uses. If retirement won that transition, bytes made readable by the racing
// client are never dispatched from this connection.
func (s *session) nextHeader() (uint32, bool) {
	var h [4]byte
	n, err := io.ReadFull(s.pc, h[:])
	s.mu.Lock()
	s.idle = false
	retiring := s.retiring || s.expired()
	s.mu.Unlock()
	if retiring {
		if n == 0 {
			// Nothing of a next request was read, so the marker tells the
			// client it is safe to repeat on another connection.
			//unchecked: the return below is unconditional either way, so checking the deadline/write outcome would not change behavior
			s.pc.SetDeadline(time.Now().Add(IOIdle()))
			//unchecked: best-effort closing-marker write; the return below is unconditional either way, and a failed write leaves the deferred pc.Close() to end the connection
			writeUint32(s.pc, sessionClosing)
		}
		return 0, false
	}
	if n == 0 {
		if os.IsTimeout(err) {
			// A natural idle timeout with no next request retires the session.
			//unchecked: the return below is unconditional either way, so checking the deadline/write outcome would not change behavior
			s.pc.SetDeadline(time.Now().Add(IOIdle()))
			//unchecked: best-effort closing-marker write; the return below is unconditional either way, and a failed write leaves the deferred pc.Close() to end the connection
			writeUint32(s.pc, sessionClosing)
		}
		return 0, false
	}
	if err != nil {
		if !os.IsTimeout(err) {
			return 0, false
		}
		// A request that began before a natural idle timeout is completed and
		// served. Explicit retirement was handled above.
		//unchecked: a failure here means the connection is already broken, which the following io.ReadFull already checks and reports
		s.pc.SetDeadline(time.Now().Add(s.l.opts.FirstRequest))
		if _, err := io.ReadFull(s.pc, h[n:]); err != nil {
			return 0, false
		}
	}
	if s.expired() {
		return 0, false
	}
	//unchecked: SetDeadline's only failure mode is an already-broken connection, which the delivered session's own checked Read/Write will surface
	s.pc.SetDeadline(time.Time{})
	return binary.BigEndian.Uint32(h[:]), true
}

func writeUint32(w io.Writer, v uint32) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, err := w.Write(b[:])
	return err
}

// sessionCall is one exchange on a session connection, as a Conn.
type sessionCall struct {
	s         *session
	mu        sync.Mutex
	header    [4]byte
	headerAt  int
	remaining uint32
	oneWay    bool
	out       [4]byte
	outAt     int
	outLeft   uint32
	replied   bool
	continued bool
	closed    bool
	broken    bool
	aborted   bool
	reading   int
	readDone  *sync.Cond
	done      chan struct{}
}

func (c *sessionCall) refuseProof(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	// Bypass sessionCall.Write, which rejects one-way replies and would
	// translate an ordinary response header into a continuing session.
	c.broken = true
	return sendProofRefusal(c.s.pc, err)
}

// requestExpires is when the call's session binding expires.
func (c *sessionCall) requestExpires() time.Time { return c.s.expires }

func (c *sessionCall) requestValid() error {
	if c.s.expired() {
		return errSessionExpired
	}
	return nil
}

func (c *sessionCall) Bind() (*identity.Binding, error) {
	if err := c.requestValid(); err != nil {
		return nil, err
	}
	if c.s.bindErr != nil {
		return nil, c.s.bindErr
	}
	return c.s.binding.Shared(), nil
}

// abort interrupts a cancelled exchange's I/O and breaks the session. The
// session and its slot remain until Close, which the handler's return makes.
func (c *sessionCall) abort() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.aborted {
		return
	}
	c.aborted = true
	c.broken = true
	//unchecked: best-effort interrupt of blocked I/O; a failure means the connection is already broken
	c.s.pc.SetDeadline(time.Now())
}

func (c *sessionCall) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.aborted {
		return net.ErrClosed
	}
	return c.s.pc.SetDeadline(t)
}

func (c *sessionCall) Read(p []byte) (int, error) {
	c.mu.Lock()
	switch {
	case c.closed || c.aborted:
		c.mu.Unlock()
		return 0, net.ErrClosed
	case c.headerAt < len(c.header):
		if c.s.expired() {
			c.broken = true
			c.mu.Unlock()
			return 0, errSessionExpired
		}
		n := copy(p, c.header[c.headerAt:])
		c.headerAt += n
		c.mu.Unlock()
		return n, nil
	case c.remaining > 0:
		if c.s.expired() {
			c.broken = true
			c.mu.Unlock()
			return 0, errSessionExpired
		}
		if uint64(len(p)) > uint64(c.remaining) {
			p = p[:c.remaining]
		}
	case c.replied:
		c.mu.Unlock()
		return 0, io.EOF
	default:
		// The request is consumed and no reply is written: a read here waits
		// for the client to hang up, as on a single-exchange connection.
		p = p[:min(len(p), 1)]
	}
	readingRequest := c.remaining > 0
	c.reading++
	c.mu.Unlock()
	n, err := c.s.pc.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reading--
	if c.readDone != nil {
		c.readDone.Broadcast()
	}
	if readingRequest && c.s.expired() {
		c.broken = true
		return 0, errSessionExpired
	}
	if c.remaining > 0 {
		c.remaining -= uint32(n)
	} else if n > 0 {
		// A byte beyond the request before the reply breaks the session.
		c.broken = true
		return n, nil
	}
	if err != nil && !os.IsTimeout(err) {
		c.broken = true
	}
	return n, err
}

func (c *sessionCall) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.aborted {
		return 0, net.ErrClosed
	}
	if c.oneWay {
		c.broken = true
		return 0, ErrUnexpectedResponse
	}
	written := 0
	if c.outAt < len(c.out) {
		n := copy(c.out[c.outAt:], p)
		c.outAt += n
		p = p[n:]
		written += n
		if c.outAt < len(c.out) {
			return written, nil
		}
		length := binary.BigEndian.Uint32(c.out[:])
		if length > lengthMask {
			c.broken = true
			return written, ErrFrameTooLarge
		}
		c.outLeft = length
		next := length | sessionFlag
		if c.s.isRetiring() {
			next = length
		}
		// One write carries the header and whatever body arrived with it.
		body := p[:min(uint64(len(p)), uint64(length))]
		buf := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(buf, next)
		copy(buf[4:], body)
		if _, err := c.s.pc.Write(buf); err != nil {
			c.broken = true
			return written, err
		}
		c.continued = next&sessionFlag != 0
		c.outLeft -= uint32(len(body))
		written += len(body)
		p = p[len(body):]
	}
	if len(p) > 0 && c.outLeft > 0 {
		chunk := p[:min(uint64(len(p)), uint64(c.outLeft))]
		n, err := c.s.pc.Write(chunk)
		c.outLeft -= uint32(n)
		written += n
		if err != nil {
			c.broken = true
			return written, err
		}
		p = p[n:]
	}
	if c.outLeft == 0 {
		c.replied = true
	}
	if len(p) > 0 {
		c.broken = true
		return written, ErrSessionProtocol
	}
	return written, nil
}

func (c *sessionCall) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.waitForShutdown()
		return nil
	}
	c.closed = true
	if c.reading > 0 {
		// A read waiting for the client to hang up must end before the
		// session reads its next request.
		c.readDone = sync.NewCond(&c.mu)
		//unchecked: best-effort interrupt of a blocked read; a failure here means the connection is already broken and the read has already returned
		c.s.pc.SetReadDeadline(time.Now())
		for c.reading > 0 {
			c.readDone.Wait()
		}
	}
	switch {
	case c.broken:
	case c.headerAt < len(c.header) || c.remaining > 0:
		// Refused before the request was read: the connection ends, as a
		// single-exchange connection does.
		c.broken = true
	case c.oneWay:
		complete := sessionFlag
		if c.s.isRetiring() {
			complete = 0
		}
		if err := writeUint32(c.s.pc, complete); err != nil {
			c.broken = true
		}
		c.continued = complete != 0
	case !c.replied:
		c.broken = true
	}
	c.mu.Unlock()
	close(c.done)
	c.waitForShutdown()
	return nil
}

func (c *sessionCall) waitForShutdown() {
	select {
	case <-c.s.l.done:
		<-c.s.done
	default:
	}
}
