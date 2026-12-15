package listen

import (
	"bufio"
	"encoding/binary"
	"errors"
	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// A channel carries concurrent calls on one bound connection (FRAMING.md
// "Channels"). The receiver binds the
// caller once, when the channel opens. Every call carries a call id, a reply
// names its call id, and a cancel control ends one call. This file is the
// receiver half; channel.go is the client half.
const (
	// channelOpen is the client's opening word. Its length bits are one
	// below the ceiling, which no request declares: a receiver that predates
	// channels refuses it as an oversized request and dispatches nothing.
	channelOpen = uint32(framing.ChannelOpen)
	// callCancel, then a call id, ends one call from the client side.
	callCancel = uint32(framing.ControlCallCancel)
	// callEnded, then a call id, says the receiver ended a call without a
	// reply. The client sees the end of stream it would see on a single
	// exchange: the call may have run.
	callEnded = uint32(framing.ControlCallEnded)
	// requestPart, then a call id and one frame, carries part of a request
	// longer than one frame.
	requestPart = uint32(framing.ControlRequestPart)
	// controlFloor and above are control words in either direction;
	// proofRefusalHeader and sessionClosing are two of them.
	controlFloor = uint32(framing.ControlFloor)
	// maxChannelFrame is one above the longest payload a call carries on a
	// channel; a longer frame travels as a single exchange.
	maxChannelFrame = controlFloor & lengthMask
	// channelCallsInFlight bounds a channel's calls from dispatch to Close.
	// At the bound the receiver reads nothing more until a call closes.
	channelCallsInFlight = int(framing.ChannelCallsInFlight)
	// channelInline is the largest request body the channel reader reads
	// before dispatch. A larger body is read by the call's own
	// ReceiveFramed, after the need check, while the reader waits.
	channelInline = 64 << 10
)

// errChannelGone is a call's I/O after its channel ended.
var errChannelGone = errors.New("listen: channel ended")

// channelSession is the receiver state of one channel. It belongs to a
// session, whose binding it shares with every call.
type channelSession struct {
	s *session
	// full marks a channel opened by a caller with no room for it: each
	// call on it is answered busy, and the channel retires.
	full atomic.Bool
	r    *bufio.Reader
	wm   sync.Mutex
	// writeBy is the write deadline set on the connection, kept so a reply
	// changes it only when its call's deadline differs.
	writeBy time.Time
	mu      sync.Mutex
	calls   map[uint32]*channelCall
	// draining holds the calls that ended before their request did: their
	// later parts and ending request are discarded.
	draining map[uint32]struct{}
	last     uint32
	slots    chan struct{}
	// reading is false once the reader has stopped: the client closed,
	// broke the protocol, or the channel was retired.
	reading bool
	// marked is set once the closing marker is written.
	marked bool
	broken bool
	gone   chan struct{}
	// caller is the description of the bound caller every call carries,
	// built once.
	callerOnce sync.Once
	caller     Seen
	// rechecked is when the binding last answered its platform recheck.
	rechecked time.Time
	// peerAlive reports whether the bound process runs. Nil asks the
	// binding; a test replaces it.
	peerAlive func(*identity.Binding) (bool, error)
}

// channelRecheck is how long a channel's platform recheck of its binding
// stands. The pipe's client process id and the held process handle's start
// time are fixed for the connection; the recheck looks for a contradiction,
// and a contradiction found within this time ends every later call.
const channelRecheck = time.Second

// check decides one call: the bound process still runs, the binding's
// platform recheck stands, and the capture meets the need.
func (c *channelSession) check(b *identity.Binding, need identity.Need) error {
	c.mu.Lock()
	alive := c.peerAlive
	c.mu.Unlock()
	if alive == nil {
		alive = (*identity.Binding).Alive
	}
	live, err := alive(b)
	if err == nil && !live {
		err = identity.ErrPeerGone
	}
	if errors.Is(err, identity.ErrPeerGone) {
		// The bound process has exited. A copy of its end held by another
		// process would keep the channel open; retiring sends that holder's
		// later calls to a new channel, bound to the holder.
		c.retire()
	}
	if err != nil {
		return err
	}
	now := time.Now()
	c.mu.Lock()
	due := now.Sub(c.rechecked) >= channelRecheck
	c.mu.Unlock()
	if due {
		if _, err := b.Peer(); err != nil {
			c.breakChannel()
			return err
		}
		c.mu.Lock()
		c.rechecked = now
		c.mu.Unlock()
	}
	return b.Captured().Check(need)
}

func (c *channelSession) seen() Seen {
	c.callerOnce.Do(func() { c.caller = SeenBy(c.s.binding, c.s.bindErr) })
	return c.caller
}

// runChannel serves a channel until its reader stops and its last call
// closes. The session's run returns only then, releasing the binding after
// every shared view is done.
func newChannelSession(s *session) *channelSession {
	return &channelSession{s: s, r: bufio.NewReaderSize(s.pc, channelInline+8), calls: map[uint32]*channelCall{},
		draining: map[uint32]struct{}{}, slots: make(chan struct{}, channelCallsInFlight), reading: true, gone: make(chan struct{})}
}

func (s *session) runChannel() {
	s.mu.Lock()
	c := s.channel
	s.mu.Unlock()
	c.read()
	c.mu.Lock()
	c.reading = false
	close(c.gone)
	open := make([]*channelCall, 0, len(c.calls))
	for _, k := range c.calls {
		open = append(open, k)
	}
	c.mu.Unlock()
	for _, k := range open {
		k.wake()
	}
	select {
	case <-c.s.l.done:
		// A closed listener ends the connection now: calls still in flight
		// fail with a closed connection, and the pipe stops admitting dials.
		//unchecked: best-effort close at shutdown; run closes it again and the caller's call already sees the closed connection
		c.s.pc.Close()
	default:
	}
	// The connection and binding stay until every dispatched call closes.
	for range cap(c.slots) {
		c.slots <- struct{}{}
	}
}

// idleDeadline is when the reader next stops to look at the channel: the idle
// limit rounded up to a whole second, never past the binding's expiry. The
// rounding lets a busy channel move its read deadline once a second instead
// of once a call.
func (c *channelSession) idleDeadline() time.Time {
	now := time.Now()
	deadline := roundUp(now.Add(c.s.l.opts.Idle), time.Second)
	if c.s.expires.After(now) && c.s.expires.Before(deadline) {
		return c.s.expires
	}
	return deadline
}

// inFlight reports how many dispatched calls have not closed.
func (c *channelSession) inFlight() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

// read is the channel's one reader. It dispatches requests in id order. It
// stops at the client's end of stream, a protocol violation or shutdown, and
// after retirement once the last dispatched call has closed: until then it
// reads on, so cancels arrive, and dispatches nothing more.
func (c *channelSession) read() {
	pc := c.s.pc
	var readBy time.Time
	var h [8]byte
	for {
		if c.shouldRetire() {
			c.retire()
		}
		if c.drained() {
			return
		}
		if next := c.idleDeadline(); !next.Equal(readBy) {
			if err := pc.SetReadDeadline(next); err != nil {
				return
			}
			readBy = next
			// The last call of a retired channel wakes the reader by
			// moving this deadline; one that closed while it was set is
			// seen here.
			if c.drained() {
				return
			}
		}
		n, err := io.ReadFull(c.r, h[:4])
		for err != nil && os.IsTimeout(err) && n > 0 {
			// A word was arriving: read the rest of it.
			readBy = c.idleDeadline()
			if serr := pc.SetReadDeadline(readBy); serr != nil {
				return
			}
			var more int
			more, err = io.ReadFull(c.r, h[n:4])
			n += more
		}
		if err != nil {
			if !os.IsTimeout(err) {
				return
			}
			if c.inFlight() == 0 && !c.isMarked() {
				// Idle past the limit.
				c.retire()
			}
			continue
		}
		word := binary.BigEndian.Uint32(h[:4])
		switch {
		case word == sessionClosing:
			return
		case word == callCancel:
			if _, err := io.ReadFull(c.r, h[4:]); err != nil {
				return
			}
			c.cancel(binary.BigEndian.Uint32(h[4:]))
			continue
		case word == requestPart:
			if c.s.capabilities&CapabilityContinued == 0 {
				// A part on a channel that never answered the bit.
				c.breakChannel()
				return
			}
			if _, err := io.ReadFull(c.r, h[4:]); err != nil {
				return
			}
			var size [4]byte
			if _, err := io.ReadFull(c.r, size[:]); err != nil {
				return
			}
			if !c.requestPart(binary.BigEndian.Uint32(h[4:]), binary.BigEndian.Uint32(size[:]), false, false) {
				return
			}
			// The handler moved the read deadline while it read the part.
			readBy = time.Time{}
			continue
		case word >= controlFloor || word&sessionFlag == 0:
			c.breakChannel()
			return
		}
		if _, err := io.ReadFull(c.r, h[4:]); err != nil {
			return
		}
		id := binary.BigEndian.Uint32(h[4:])
		length := word & lengthMask
		if c.partsOpen(id) {
			// The ending request of a call that arrived in parts.
			if !c.requestPart(id, length, true, word&oneWayFlag != 0) {
				return
			}
			readBy = time.Time{}
			continue
		}
		c.mu.Lock()
		ordered := id > c.last
		c.mu.Unlock()
		if !ordered {
			c.breakChannel()
			return
		}
		if c.shouldRetire() {
			c.retire()
		}
		if c.isMarked() {
			// Nothing of this request is dispatched; the marker names the
			// last call that was, and the client repeats this one.
			if err := c.discard(length); err != nil {
				return
			}
			readBy = time.Time{}
			continue
		}
		select {
		case c.slots <- struct{}{}:
		default:
			// A full channel: stop reading until a call closes.
			select {
			case c.slots <- struct{}{}:
			case <-c.s.l.done:
				return
			}
		}
		k := &channelCall{c: c, id: id, oneWay: word&oneWayFlag != 0, length: length, wakeup: make(chan struct{}, 1)}
		binary.BigEndian.PutUint32(k.header[:], length)
		if length <= channelInline {
			k.body = make([]byte, length)
			if _, err := io.ReadFull(c.r, k.body); err != nil {
				<-c.slots
				return
			}
			if c.s.expired() {
				// A request whose body completed after the binding's
				// maximum age is never dispatched.
				<-c.slots
				c.retire()
				continue
			}
		} else {
			k.remaining = length
			k.bodyRead = make(chan struct{})
		}
		c.mu.Lock()
		c.last = id
		c.calls[id] = k
		c.mu.Unlock()
		if !c.s.l.deliver(k) {
			// The closed listener closed the call, which released its slot.
			return
		}
		if k.bodyRead != nil {
			<-k.bodyRead
			k.mu.Lock()
			left, failed := k.remaining, k.readFailed
			k.remaining = 0
			k.mu.Unlock()
			if failed {
				return
			}
			if left > 0 {
				if err := c.discard(left); err != nil {
					return
				}
			}
			if length > DefaultMaxFrame {
				// The call's own deadline bounded this read.
				readBy = time.Time{}
			}
		}
	}
}

// shouldRetire reports a channel the listener or its binding's age retires,
// and a channel whose peer's code check could not be performed once it has
// dispatched one call.
func (c *channelSession) shouldRetire() bool {
	c.mu.Lock()
	dispatched := c.last != 0
	c.mu.Unlock()
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.s.retiring || c.s.expired() || c.s.rebindAfterCall && dispatched
}

func (c *channelSession) isMarked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.marked
}

// drained reports a retired channel with no call left, or any channel at
// shutdown, whose reader stops.
func (c *channelSession) drained() bool {
	select {
	case <-c.s.l.done:
		return true
	default:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return (c.marked || c.broken) && len(c.calls) == 0
}

// retire writes the closing marker with the last dispatched call id, once.
// After it the channel dispatches nothing; dispatched calls still reply.
func (c *channelSession) retire() {
	c.wm.Lock()
	defer c.wm.Unlock()
	c.mu.Lock()
	if c.marked || c.broken {
		c.mu.Unlock()
		return
	}
	c.marked = true
	last := c.last
	c.mu.Unlock()
	var b [8]byte
	binary.BigEndian.PutUint32(b[:4], sessionClosing)
	binary.BigEndian.PutUint32(b[4:], last)
	//unchecked: a failed marker write leaves the client its end of stream, which it reports as transport loss
	c.setWriteDeadline(c.idleDeadline())
	c.writeBy = time.Time{}
	//unchecked: as above
	c.s.pc.Write(b[:])
}

// breakChannel ends a channel whose bytes can no longer be trusted to be
// framed: its connection closes and its calls see the end of stream.
func (c *channelSession) breakChannel() {
	c.mu.Lock()
	c.broken = true
	c.mu.Unlock()
	//unchecked: closing a connection already treated as ended
	c.s.pc.Close()
}

func (c *channelSession) cancel(id uint32) {
	c.mu.Lock()
	k := c.calls[id]
	delete(c.draining, id)
	if k != nil {
		k.mu.Lock()
		k.cancelled = true
		// A cancelled request sends no more parts.
		k.lastSeen = true
		k.mu.Unlock()
	}
	c.mu.Unlock()
	if k != nil {
		k.wake()
	}
}

// write sends one complete control or reply, its id and body, in one write
// under the channel's write lock. deadline bounds the write; zero leaves it
// unbounded.
func (c *channelSession) write(word, id uint32, body []byte, deadline time.Time) error {
	head, rest := frameParts(word, id, body)
	c.wm.Lock()
	defer c.wm.Unlock()
	c.mu.Lock()
	broken := c.broken
	c.mu.Unlock()
	if broken {
		return errChannelGone
	}
	if !deadline.IsZero() {
		deadline = roundUp(deadline, writeSlack)
	}
	if !deadline.Equal(c.writeBy) {
		if err := c.setWriteDeadline(deadline); err != nil {
			return err
		}
		c.writeBy = deadline
	}
	n, err := c.s.pc.Write(head)
	if err == nil && len(rest) > 0 {
		var more int
		more, err = c.s.pc.Write(rest)
		n += more
	}
	if err != nil && n > 0 {
		// A partial frame leaves the client unable to find the next one.
		c.mu.Lock()
		c.broken = true
		c.mu.Unlock()
		//unchecked: closing a connection already treated as ended
		c.s.pc.Close()
	}
	return err
}

// channelCall is one call on a channel, as the Conn a handler receives.
type channelCall struct {
	c         *channelSession
	id        uint32
	oneWay    bool
	length    uint32
	header    [4]byte
	headerAt  int
	body      []byte
	bodyAt    int
	remaining uint32
	bodyRead  chan struct{}
	parts     // a request that arrives in parts
	// wakeup wakes the call's waiting read after its request (await), and
	// partWake the handler waiting for its request's next part (readParts).
	// Each has one waiter: a watch for the caller's end awaits while the
	// handler reads the parts, and a token one of them took never reaches
	// the other.
	wakeup   chan struct{}
	partWake chan struct{}
	mu       sync.Mutex
	deadline time.Time
	// reading and partReading say await and readParts wait, each for its
	// own wakeup; a deadline set meanwhile wakes them.
	reading     bool
	partReading bool
	readFailed  bool
	out         []byte
	replied     bool
	cancelled   bool
	aborted     bool
	closed      bool
}

func (k *channelCall) wake() {
	select {
	case k.wakeup <- struct{}{}:
	default:
	}
	select {
	case k.partWake <- struct{}{}:
	default:
	}
}

func (k *channelCall) sessionDone() <-chan struct{} { return k.c.gone }

func (k *channelCall) requestValid() error {
	if k.c.s.expired() {
		return errSessionExpired
	}
	return nil
}

func (k *channelCall) connectionCaller() RequestCaller { return k.c.s.connectionCaller() }

func (k *channelCall) Bind() (*identity.Binding, error) {
	if err := k.requestValid(); err != nil {
		return nil, err
	}
	if k.c.s.bindErr != nil {
		return nil, k.c.s.bindErr
	}
	return k.c.s.binding.Shared(), nil
}

func (k *channelCall) SetDeadline(t time.Time) error {
	k.mu.Lock()
	if k.closed || k.aborted {
		k.mu.Unlock()
		return net.ErrClosed
	}
	k.deadline = t
	waiting := k.reading || k.partReading
	err := k.streamDeadline(t)
	k.mu.Unlock()
	if waiting {
		k.wake()
	}
	return err
}

// abort ends a cancelled call's I/O. The channel and the call's slot stay
// until Close; other calls on the channel are not affected.
func (k *channelCall) abort() {
	k.mu.Lock()
	if k.closed || k.aborted {
		k.mu.Unlock()
		return
	}
	k.aborted = true
	//unchecked: best-effort interrupt of a blocked body read; a failure means the connection is already broken
	k.streamDeadline(time.Now())
	if k.continued && k.partOffered {
		//unchecked: as above, for a part being read
		k.c.s.pc.SetReadDeadline(time.Now())
	}
	k.mu.Unlock()
	k.wake()
}

func (k *channelCall) Read(p []byte) (int, error) {
	k.mu.Lock()
	switch {
	case k.closed || k.aborted:
		k.mu.Unlock()
		return 0, net.ErrClosed
	case k.headerAt < len(k.header):
		n := copy(p, k.header[k.headerAt:])
		k.headerAt += n
		k.mu.Unlock()
		return n, nil
	case k.body != nil && k.bodyAt < len(k.body):
		n := copy(p, k.body[k.bodyAt:])
		k.bodyAt += n
		k.mu.Unlock()
		return n, nil
	case k.remaining > 0:
		k.mu.Unlock()
		return k.readStream(p)
	case k.replied:
		k.mu.Unlock()
		return 0, io.EOF
	}
	k.mu.Unlock()
	return k.await()
}

// readStream reads a large body from the channel, whose reader waits until
// this body is consumed or the call closes.
func (k *channelCall) readStream(p []byte) (int, error) {
	k.mu.Lock()
	if uint64(len(p)) > uint64(k.remaining) {
		p = p[:k.remaining]
	}
	k.mu.Unlock()
	n, err := k.c.r.Read(p)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.remaining -= uint32(n)
	if err != nil {
		k.readFailed = true
	}
	if k.remaining == 0 || err != nil {
		k.releaseBody()
	}
	if err == nil && k.remaining == 0 && k.c.s.expired() {
		return n, errSessionExpired
	}
	return n, err
}

// releaseBody hands the channel back to its reader. The caller holds k.mu.
func (k *channelCall) releaseBody() {
	if k.bodyRead != nil {
		select {
		case <-k.bodyRead:
		default:
			close(k.bodyRead)
		}
	}
}

// await is a read after the request and before the reply: it waits, as a
// single exchange's read waits for the client to hang up, until the client
// cancels the call, the channel ends, the call aborts or its deadline passes.
func (k *channelCall) await() (int, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		k.mu.Lock()
		switch {
		case k.closed || k.aborted:
			k.mu.Unlock()
			return 0, net.ErrClosed
		case k.cancelled:
			k.mu.Unlock()
			return 0, io.EOF
		}
		select {
		case <-k.c.gone:
			k.mu.Unlock()
			return 0, io.EOF
		default:
		}
		deadline := k.deadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			k.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		k.reading = true
		k.mu.Unlock()
		var expired <-chan time.Time
		if !deadline.IsZero() {
			if timer == nil {
				timer = time.NewTimer(time.Until(deadline))
			} else {
				timer.Reset(time.Until(deadline))
			}
			expired = timer.C
		}
		select {
		case <-k.wakeup:
		case <-k.c.gone:
		case <-expired:
		}
		k.mu.Lock()
		k.reading = false
		k.mu.Unlock()
	}
}

// replyFrame sends the call's one reply.
func (k *channelCall) replyFrame(frame []byte) error {
	k.mu.Lock()
	switch {
	case k.closed || k.aborted:
		k.mu.Unlock()
		return net.ErrClosed
	case k.oneWay:
		k.mu.Unlock()
		return ErrUnexpectedResponse
	case k.cancelled:
		k.mu.Unlock()
		return io.ErrClosedPipe
	case k.replied:
		k.mu.Unlock()
		return ErrSessionProtocol
	}
	k.replied = true
	k.mu.Unlock()
	select {
	case <-k.c.gone:
		if k.c.isBroken() {
			return io.ErrClosedPipe
		}
	default:
	}
	// A reply the caller does not take ends once no byte moves for the idle
	// limit.
	return k.c.write(sessionFlag|uint32(len(frame)), k.id, frame, time.Now().Add(IOIdle()))
}

// setWriteDeadline bounds the connection's writes on a transport that can
// bound them apart from reads; another transport's writes stay unbounded.
func (c *channelSession) setWriteDeadline(t time.Time) error {
	if w, ok := c.s.pc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return w.SetWriteDeadline(t)
	}
	return nil
}

func (c *channelSession) isBroken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.broken
}

// Write takes one length header and its body, as writeFrame writes them,
// and sends them as the call's reply.
func (k *channelCall) Write(p []byte) (int, error) {
	k.mu.Lock()
	if k.closed || k.aborted {
		k.mu.Unlock()
		return 0, net.ErrClosed
	}
	k.out = append(k.out, p...)
	out := k.out
	k.mu.Unlock()
	if len(out) < 4 {
		return len(p), nil
	}
	length := binary.BigEndian.Uint32(out[:4])
	if uint64(length) >= uint64(maxChannelFrame) {
		return 0, ErrFrameTooLarge
	}
	switch {
	case uint64(len(out)) < 4+uint64(length):
		return len(p), nil
	case uint64(len(out)) > 4+uint64(length):
		return 0, ErrSessionProtocol
	}
	if err := k.replyFrame(out[4:]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// refuseProof answers this call with the caller-proof refusal control. The
// channel continues: the refusal ends this call only.
func (k *channelCall) refuseProof(err error) error {
	k.mu.Lock()
	if k.closed || k.replied {
		k.mu.Unlock()
		return net.ErrClosed
	}
	k.replied = true
	deadline := k.deadline
	k.mu.Unlock()
	word := proofRefusalBytes(err)
	return k.c.write(proofRefusalHeader, k.id, word[4:], deadline)
}

func (k *channelCall) Close() error {
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return nil
	}
	k.closed = true
	replied, cancelled := k.replied, k.cancelled
	requestRead := k.remaining == 0 && k.headerAt == len(k.header) && (!k.continued || k.requestDone)
	k.releaseBody()
	k.takePart()
	deadline := k.deadline
	k.mu.Unlock()
	k.wake()
	if !replied && !cancelled {
		// A one-way call that was read completes on Close; any other call
		// closed without a reply ends with the control that says so.
		word, deadline := callEnded, deadline
		if k.oneWay && requestRead {
			word = sessionFlag
		}
		if deadline.IsZero() || deadline.Before(time.Now()) {
			deadline = k.c.idleDeadline()
		}
		//unchecked: a failed write ends the channel, whose client then reports this call as transport loss
		k.c.write(word, k.id, nil, deadline)
	}
	c := k.c
	c.mu.Lock()
	delete(c.calls, k.id)
	k.mu.Lock()
	if k.continued && !k.lastSeen {
		// The request's later parts are still coming: they are discarded.
		c.drainLater(k.id)
	}
	k.mu.Unlock()
	last := c.marked && len(c.calls) == 0
	c.mu.Unlock()
	<-c.slots
	if last {
		// The reader of a retired channel stops after its last call.
		//unchecked: a reader that cannot be woken stops at its next deadline, a second later
		c.s.pc.SetReadDeadline(time.Now())
	}
	return nil
}

// roundUp moves t up to the next whole unit of the wall clock and keeps its
// monotonic reading, so a deadline made from it follows elapsed time when
// the wall clock is corrected.
func roundUp(t time.Time, unit time.Duration) time.Time {
	return t.Add(t.Truncate(unit).Sub(t) + unit)
}
