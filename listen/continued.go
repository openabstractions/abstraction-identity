package listen

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
)

// A request longer than one frame travels as parts on its own call. A part is requestPart, the call id and one frame; the
// call's ordinary request with the same id carries the last bytes and ends
// the request. The receiver dispatches the call at its first part and its
// handler reads the parts in order as one stream, straight from the channel:
// the channel's reader offers one part at a time and reads on only once the
// handler has taken it, so a sender faster than its handler waits in its own
// write.

// CapabilityContinued in a channel's opening answer says the receiver takes a
// request in parts.
const CapabilityContinued = uint32(framing.CapabilityContinued)

// capabilityAnswerer is a message listener that answers the session hello's
// words when its session opens: an XPC listener's bootstrap reply.
type capabilityAnswerer interface {
	answerCapabilities(capabilities uint32, parts bool)
}

// errRequestCancelled is a read of a request in parts whose sender cancelled
// the call before its ending request: nothing of the request may be taken.
var errRequestCancelled = errors.New("listen: the caller cancelled the request before its end")

// parts is the receiver state of a call whose request arrives in parts.
type parts struct {
	// continued marks the call; the fields below belong to it.
	continued bool
	// partOffered says the channel's reader waits for the handler to take
	// the part of partLen bytes, of which partLeft are unread.
	partOffered bool
	partLen     uint32
	partLeft    uint32
	// partChecked says partLen was held against the handler's maximum.
	partChecked bool
	// partFinal marks the offered part as the ending request.
	partFinal bool
	// partTaken closes when the handler has taken the offered part or the
	// call ends; the reader then reads on.
	partTaken chan struct{}
	// lastSeen says no more words of this request come: its ending request
	// was offered or the caller cancelled it.
	lastSeen bool
	// requestDone says the handler read the ending request's last byte.
	requestDone bool
	// partsErr ends the request for good: every later read returns it, so
	// a request that failed never reads as complete.
	partsErr error
}

// partsOpen reports a call whose request is still arriving in parts, or one
// whose later parts are discarded.
func (c *channelSession) partsOpen(id uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.draining[id]; ok {
		return true
	}
	k := c.calls[id]
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.continued && !k.lastSeen
}

// drainLater discards the later parts of call id. The caller holds c.mu. A
// client that leaves more ended requests open than a channel has calls
// breaks the protocol, and the channel ends.
func (c *channelSession) drainLater(id uint32) {
	if _, ok := c.draining[id]; ok {
		return
	}
	if len(c.draining) >= channelCallsInFlight {
		c.broken = true
		//unchecked: closing a connection already treated as ended
		c.s.pc.Close()
		return
	}
	c.draining[id] = struct{}{}
}

// requestPart handles one part of call id, or its ending request when final:
// it starts the call at its first part, offers the part to the call's handler
// and waits until the handler has taken it. It reports false when the reader
// stops.
func (c *channelSession) requestPart(id, length uint32, final, oneWay bool) bool {
	if length > lengthMask {
		c.breakChannel()
		return false
	}
	c.mu.Lock()
	if _, ok := c.draining[id]; ok {
		if final {
			delete(c.draining, id)
		}
		c.mu.Unlock()
		return c.discard(length) == nil
	}
	if k := c.calls[id]; k != nil {
		taken, ok := k.offer(length, final, oneWay)
		if !ok {
			c.mu.Unlock()
			return c.discard(length) == nil
		}
		c.mu.Unlock()
		return c.waitTaken(k, taken)
	}
	fresh := id > c.last && !final
	c.mu.Unlock()
	if !fresh {
		c.breakChannel()
		return false
	}
	if c.shouldRetire() {
		c.retire()
	}
	if c.isMarked() {
		// Nothing of this request is dispatched; the client repeats the
		// call on a new channel and its later parts are discarded here.
		return c.discard(length) == nil
	}
	select {
	case c.slots <- struct{}{}:
	default:
		select {
		case c.slots <- struct{}{}:
		case <-c.s.l.done:
			return false
		}
	}
	k := &channelCall{c: c, id: id, headerAt: 4, wakeup: make(chan struct{}, 1), partWake: make(chan struct{}, 1)}
	k.continued = true
	c.mu.Lock()
	c.last = id
	c.calls[id] = k
	taken, _ := k.offer(length, false, false)
	c.mu.Unlock()
	if !c.s.l.deliver(k) {
		return false
	}
	return c.waitTaken(k, taken)
}

// offer puts a part before the handler. The caller holds c.mu. ok is false
// for a call that ended: its part is discarded.
func (k *channelCall) offer(length uint32, final, oneWay bool) (taken chan struct{}, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if final {
		k.lastSeen = true
		k.oneWay = oneWay
	}
	if !k.continued || k.closed || k.aborted || k.cancelled {
		if !final && k.continued {
			k.c.drainLater(k.id)
		}
		return nil, false
	}
	taken = make(chan struct{})
	k.partOffered, k.partLen, k.partLeft, k.partChecked, k.partFinal, k.partTaken = true, length, length, false, final, taken
	k.wake()
	return taken, true
}

// waitTaken waits until the handler has taken the offered part, then
// discards what the handler left unread.
func (c *channelSession) waitTaken(k *channelCall, taken chan struct{}) bool {
	select {
	case <-taken:
	case <-c.s.l.done:
		return false
	}
	k.mu.Lock()
	left, failed := k.partLeft, k.readFailed
	k.partLeft, k.partOffered = 0, false
	k.mu.Unlock()
	if failed {
		return false
	}
	if left > 0 {
		return c.discard(left) == nil
	}
	return true
}

// takePart hands the channel back to its reader. The caller holds k.mu.
func (k *channelCall) takePart() {
	if k.partTaken == nil {
		return
	}
	select {
	case <-k.partTaken:
	default:
		close(k.partTaken)
	}
}

// readParts reads the request's parts in order. It returns io.EOF only after
// the ending request's last byte. A part over limit returns
// ErrFrameTooLarge before any of its bytes is read.
// Each read waits until, the stalled-I/O clock of this read alone: the
// call's own deadline, which its handler and WaitContext use, stays as it is.
func (k *channelCall) readParts(p []byte, limit uint32, until time.Time) (int, error) {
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
		case k.partsErr != nil:
			err := k.partsErr
			k.mu.Unlock()
			return 0, err
		case k.requestDone:
			k.mu.Unlock()
			return 0, io.EOF
		case k.cancelled:
			k.mu.Unlock()
			return 0, errRequestCancelled
		}
		if k.partOffered && k.partTaken != nil && !isClosed(k.partTaken) {
			if !k.partChecked {
				// Each part is held against the receiver's maximum, and
				// the session's age bounds a sender that drips its parts.
				switch {
				case k.partLen > limit:
					k.partsErr = ErrFrameTooLarge
				case k.c.s.expired():
					k.partsErr = errSessionExpired
				}
				if k.partsErr != nil {
					err := k.partsErr
					k.mu.Unlock()
					return 0, err
				}
				k.partChecked = true
			}
			if k.partLeft == 0 {
				return k.partEnded(0, nil)
			}
			if len(p) == 0 {
				k.mu.Unlock()
				return 0, nil
			}
			want := min(uint64(len(p)), uint64(k.partLeft))
			// The reader waits while the handler reads the part straight
			// from the channel, under the call's own deadline.
			err := k.c.s.pc.SetReadDeadline(until)
			k.mu.Unlock()
			if err != nil {
				return 0, err
			}
			n, err := k.c.r.Read(p[:want])
			k.mu.Lock()
			k.partLeft -= uint32(n)
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				k.readFailed = true
				k.partsErr = err
				k.takePart()
				k.mu.Unlock()
				return n, err
			}
			if k.partLeft == 0 {
				return k.partEnded(n, nil)
			}
			k.mu.Unlock()
			return n, nil
		}
		select {
		case <-k.c.gone:
			k.mu.Unlock()
			return 0, io.ErrUnexpectedEOF
		default:
		}
		deadline := until
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			k.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		k.partReading = true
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
		case <-k.partWake:
		case <-k.c.gone:
		case <-expired:
		}
		k.mu.Lock()
		k.partReading = false
		k.mu.Unlock()
	}
}

// partEnded hands back a part the handler read to its end. The caller holds
// k.mu, which partEnded releases. The ending request's end is the request's:
// one that ends after the binding's maximum age is never taken.
func (k *channelCall) partEnded(n int, err error) (int, error) {
	if k.partFinal {
		if k.c.s.expired() {
			k.partsErr = errSessionExpired
			err = k.partsErr
		} else {
			k.requestDone = true
		}
	}
	k.partOffered = false
	k.takePart()
	k.mu.Unlock()
	return n, err
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// ReceiveFramedContinued is ReceiveFramed for a handler that takes a request
// in parts. It is the library's own way to receive such a request,
// for receivers and generated dispatchers; apps make no new call. Such a call's Frame is nil, Continued reports true, and
// Request reads its bytes in order as they arrive. Any other call is received
// as ReceiveFramed receives it. A listener answers the capability only when
// SessionOptions.ContinuedRequests is set.
func ReceiveFramedContinued(parent context.Context, c Conn, need identity.Need, maxFrame uint32) (*FramedCall, error) {
	return receiveFramed(parent, c, need, maxFrame, true)
}

// Continued reports a call whose request arrives in parts. Receivers and
// generated dispatchers read it; apps make no new call.
func (k *FramedCall) Continued() bool { return k != nil && k.parts != nil }

// Request reads the call's request: Frame's bytes, or a request in parts as
// its parts arrive. It returns io.EOF only after the request's last byte; a
// request that does not end, because its caller cancelled it, its channel
// ended or no byte came within the stalled-I/O limit, ends with another
// error, and the handler takes nothing of it. A part over the receiver's
// maximum refuses the call as too large.
func (k *FramedCall) Request() io.Reader {
	if k.parts != nil {
		return k.parts
	}
	return bytes.NewReader(k.Frame)
}

// partsReader reads a request in parts for its FramedCall.
type partsReader struct {
	k  *FramedCall
	ch *channelCall
}

func (r *partsReader) Read(p []byte) (int, error) {
	// Each read runs under the stalled-I/O clock, which leaves the call's
	// deadline alone: a handler that works between its reads keeps its
	// WaitContext.
	n, err := r.ch.readParts(p, r.k.limit, time.Now().Add(IOIdle()))
	switch {
	case err == nil:
		return n, nil
	case errors.Is(err, io.EOF):
	case errors.Is(err, ErrFrameTooLarge):
		slog.Info("listen: a request part was over the receiver's maximum; the call was refused as too large",
			"caller", r.k.Caller.String(), "call", r.ch.id, "max_frame", r.k.limit)
		//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
		r.k.refuseRequest(0, ErrFrameTooLarge)
	case errors.Is(err, errSessionExpired):
		// Nothing of the request ran: the caller sends it again on a new
		// channel by itself.
		slog.Info("listen: a request in parts reached its session's age; it was not dispatched and its caller may send it again",
			"caller", r.k.Caller.String(), "call", r.ch.id, "cause", causeBindingAge)
		//unchecked: the receiver reports the refusal; a failed control write leaves the caller with a transport failure
		r.k.refuseRequest(0, ErrRequestBusy)
	}
	return n, err
}

// RefuseParts refuses a request in parts whose method takes none: too large,
// never dispatched. It closes the call. It is the library's own
// refusal for generated dispatchers; apps make no new call. A dispatcher calls it after
// reading at most the envelope's head and before acting on the request.
func (k *FramedCall) RefuseParts() error {
	if !k.Continued() {
		return errors.New("listen: the request did not arrive in parts")
	}
	err := k.refuseParts()
	k.Close()
	return err
}

// refuseParts answers a request in parts that its handler does not take: too
// large, never dispatched.
func (k *FramedCall) refuseParts() error {
	slog.Info("listen: a request arrived in parts at a handler that takes none; the call was refused as too large",
		"caller", k.Caller.String(), "call", k.callID())
	if k.refuseMessage != nil {
		return k.refuseMessage()
	}
	return k.refuseRequest(0, ErrFrameTooLarge)
}

// mayContinue reports whether a request over this client's frame maximum may
// go in parts: a client with no maximum of its own, the local platform dialer,
// and an endpoint not known to predate channels or to serve one exchange per
// connection. The channel's opening answer decides. A caller's own MaxFrame
// bounds the whole request, which is refused before any connection.
func (c FrameClient) mayContinue() bool {
	if c.Dialer != nil || c.noChannel || !c.defaultFrame() {
		return false
	}
	key := c.poolKey()
	now := time.Now()
	return !channels.isOlder(key, now) && !frames.isSingle(key, now)
}

// partSize is the length of each part this client sends: its request maximum,
// below the channel's ceiling.
func (c FrameClient) partSize() int {
	return int(min(c.requestLimit(), maxChannelFrame-1))
}

// callInParts sends a request over the client's frame maximum in parts on the
// endpoint's channel. A receiver whose opening answer lacks
// CapabilityContinued receives nothing of it, and the call fails as too large
// before any write. The request goes without timeout_ms, whose size
// bound would cut it; the caller's deadline reaches the receiver as the cancel control.
func (c FrameClient) callInParts(ctx context.Context, frame []byte, limit uint32, oneWay bool) ([]byte, error) {
	key := c.poolKey()
	for attempt := 0; attempt < sessionAttempts; attempt++ {
		ch, plain, err := c.channel(ctx, key)
		if errors.Is(err, errNoChannel) {
			return nil, errRequestTooLarge
		}
		if err != nil {
			return nil, err
		}
		if plain != nil {
			//unchecked: the declined connection carried nothing of this call
			plain.Close()
			if frames.isSingle(key, time.Now()) {
				return nil, errRequestTooLarge
			}
			// Declined for now: the receiver takes parts on another try.
			return nil, &requestRefusal{ErrRequestBusy}
		}
		if ch.capabilities&CapabilityContinued == 0 {
			return nil, errRequestTooLarge
		}
		reply, err := ch.callParts(ctx, frame, limit, oneWay, c.partSize())
		if errors.Is(err, errUndispatched) {
			continue
		}
		if errors.Is(err, ErrRequestBusy) && attempt+1 < sessionAttempts {
			// The receiver took nothing, as at its session's age: the
			// request goes again, on a new channel when this one retired.
			continue
		}
		return reply, err
	}
	return nil, ErrSessionProtocol
}

// callParts writes frame as parts of at most size bytes and an ending request
// with the last bytes, then waits for the reply as call does. Other calls'
// words may go between the parts. A call that ends, is refused or is
// cancelled before its ending request stops sending and cancels its id, so
// the receiver discards nothing more of it.
func (ch *clientChannel) callParts(ctx context.Context, frame []byte, limit uint32, oneWay bool, size int) ([]byte, error) {
	w := &callWaiter{result: make(chan callResult, 1), limit: limit, oneWay: oneWay}
	deadline, _ := ctx.Deadline()
	var budget time.Duration
	if !deadline.IsZero() {
		budget = time.Until(deadline)
	}
	ch.wm.Lock()
	ch.mu.Lock()
	if ch.closing {
		ch.mu.Unlock()
		ch.wm.Unlock()
		return nil, errUndispatched
	}
	ch.next++
	id := ch.next
	if id == maxCallID {
		ch.closing = true
		channels.drop(ch)
	}
	ch.waiting[id] = w
	ch.mu.Unlock()
	for off, first := 0, true; ; first = false {
		if !first {
			// The call may have its answer before its request ends.
			select {
			case r := <-w.result:
				go ch.cancel(id, budget)
				return r.frame, r.err
			case <-ctx.Done():
				if ch.forget(id) {
					go ch.cancel(id, budget)
					return nil, ctx.Err()
				}
				r := <-w.result
				return r.frame, r.err
			default:
			}
			ch.wm.Lock()
		}
		piece := frame[off : off+min(size, len(frame)-off)]
		off += len(piece)
		var head []byte
		if off < len(frame) {
			head = partsRequestHead(id, len(piece))
		} else {
			word := sessionFlag | uint32(len(piece))
			if oneWay {
				word |= oneWayFlag
			}
			head = make([]byte, 8)
			binary.BigEndian.PutUint32(head, word)
			binary.BigEndian.PutUint32(head[4:], id)
		}
		if beforePartWrite != nil {
			beforePartWrite(first)
		}
		n, err := ch.writeCancellable(ctx, head, piece, deadline)
		ch.wm.Unlock()
		if err != nil {
			ch.forget(id)
			if n > 0 {
				// A part cut short leaves the channel without framing.
				ch.end(err)
			} else if !first {
				// Nothing of this part left: the channel goes on, and the
				// receiver drops the parts it has.
				go ch.cancel(id, budget)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if first && n == 0 {
				// No byte reached the receiver.
				return nil, errUndispatched
			}
			return nil, err
		}
		if off == len(frame) {
			break
		}
	}
	select {
	case r := <-w.result:
		return r.frame, r.err
	case <-ctx.Done():
		if ch.forget(id) {
			go ch.cancel(id, budget)
			return nil, ctx.Err()
		}
		r := <-w.result
		return r.frame, r.err
	}
}

// writeCancellable is writeLocked for a part, which a slow receiver may hold:
// the call's cancellation interrupts the write. A part cut short leaves the
// channel without framing, and the caller ends it.
func (ch *clientChannel) writeCancellable(ctx context.Context, head, rest []byte, deadline time.Time) (int, error) {
	if err := ch.writeDeadline(deadline); err != nil {
		return 0, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		if beforePartInterrupt != nil {
			beforePartInterrupt()
		}
		//unchecked: a write the deadline cannot interrupt ends at the call's own deadline
		ch.conn.Conn.SetWriteDeadline(time.Now())
	})
	// A cancel before the watch began is seen here: its deadline set
	// above would otherwise stand.
	var n int
	err := ctx.Err()
	if err == nil {
		n, err = ch.writeAll(head, rest)
	}
	if !stop() {
		<-interrupted
		// The next write sets its own deadline again.
		ch.writeBy = time.Unix(1, 0)
	}
	return n, err
}

// beforePartInterrupt and beforePartWrite, set by tests, run before a cancel
// interrupts a part's write and before a part's write.
var (
	beforePartInterrupt func()
	beforePartWrite     func(first bool)
)

// partsRequestHead is the 12-byte head of a part: the control word, the call
// id and the frame's length.
func partsRequestHead(id uint32, n int) []byte {
	head := make([]byte, 12)
	binary.BigEndian.PutUint32(head, requestPart)
	binary.BigEndian.PutUint32(head[4:], id)
	binary.BigEndian.PutUint32(head[8:], uint32(n))
	return head
}

// headLength is how much of a request in parts is kept to name its service
// and method: the envelope puts both before its arguments.
const headLength = 4 << 10

// placeAtEnd reads a request in parts and takes the host's place once the
// request is whole: a sender still sending holds no place, and the channel's
// reader never waits for one. The request's end is reported only with the
// place taken and the caller checked again.
type placeAtEnd struct {
	k      *FramedCall
	parent context.Context
	r      io.Reader
	head   []byte
	size   int64
	err    error
}

func (p *placeAtEnd) Read(b []byte) (int, error) {
	if p.err != nil {
		return 0, p.err
	}
	n, err := p.r.Read(b)
	p.size += int64(n)
	if keep := min(n, headLength-len(p.head)); keep > 0 {
		p.head = append(p.head, b[:keep]...)
	}
	if errors.Is(err, io.EOF) {
		err = p.whole()
		if err == nil {
			err = io.EOF
		}
	}
	if err != nil {
		p.err = err
	}
	return n, err
}

// whole takes the place of the request just ended and checks its caller
// again, as a request in one frame is checked before dispatch.
func (p *placeAtEnd) whole() error {
	k := p.k
	named := headEnvelope(p.head)
	k.mu.Lock()
	b := k.binding
	k.mu.Unlock()
	caller := k.callerOf(b)
	// Whole requests waiting for a place count against their caller's
	// reading slots, as a request in one frame does.
	leave, err := requestReading.enter(k.ctx, caller)
	if err != nil {
		return err
	}
	defer leave()
	if err := k.waitForPlaceOf(p.parent, k.conn, caller, named, p.size); err != nil {
		return err
	}
	if err := k.recheckAdmission(); err != nil {
		//unchecked: notDispatched reports the cause; the handler takes nothing of the request
		k.notDispatched(named, err)
		return err
	}
	return nil
}

// headEnvelope is an envelope naming the service and method a request's head
// names, for the answers the receiver gives in its name. A head that names
// neither gives an envelope with empty names.
func headEnvelope(head []byte) []byte {
	var named struct {
		Service string `json:"service"`
		Method  string `json:"method"`
	}
	d := json.NewDecoder(bytes.NewReader(head))
	if t, err := d.Token(); err == nil && t == json.Delim('{') {
		for d.More() {
			key, err := d.Token()
			if err != nil {
				break
			}
			var value any = new(json.RawMessage)
			switch key {
			case "service":
				value = &named.Service
			case "method":
				value = &named.Method
			case "arguments":
				// The arguments follow both names and may be long.
				value = nil
			}
			if value == nil || d.Decode(value) != nil {
				break
			}
		}
	}
	envelope, err := json.Marshal(named)
	if err != nil {
		return nil
	}
	return envelope
}
