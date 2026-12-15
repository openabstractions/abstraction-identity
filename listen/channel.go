package listen

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// The client half of channels (session_calls.go, ipc CONTRACT.md
// "Channels"): one bound connection per endpoint and server expectation,
// opened by the first call and kept for every later one. Calls on it run
// concurrently; one reader goroutine waits in the kernel for replies and
// costs nothing while the channel is idle.

// errNoChannel means the endpoint answered the opening as a receiver that
// predates channels, or declined it: nothing was dispatched, and the call
// goes by the older forms.
var errNoChannel = errors.New("listen: the endpoint does not serve channels")

// errUndispatched means the receiver retired the channel before it read the
// call, or the call's request reached no receiver: it repeats on a new one.
var errUndispatched = errors.New("listen: call not dispatched")

// maxCallID is the last call id a channel uses before it retires itself.
const maxCallID = 1<<32 - 1

// writeSlack rounds a write deadline up, so calls in quick succession share
// one deadline on the connection instead of setting a timer each.
const writeSlack = 100 * time.Millisecond

type channelRegistry struct {
	mu      sync.Mutex
	open    map[string]*clientChannel
	opening map[string]*channelOpening
	// older holds endpoints that answered the opening as an older receiver,
	// until when calls go by the older forms without asking again.
	older map[string]time.Time
}

type channelOpening struct {
	ready chan struct{}
	err   error
	// declined is set when the endpoint knows channels and had none free: a
	// request that needs its stated size opens its own connection.
	declined bool
}

var channels = &channelRegistry{open: map[string]*clientChannel{}, opening: map[string]*channelOpening{}, older: map[string]time.Time{}}

func (r *channelRegistry) isOlder(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.older[key]
	if ok && now.After(until) {
		delete(r.older, key)
		return false
	}
	return ok
}

func (r *channelRegistry) markOlder(key string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.older[key] = now.Add(singleMemory)
}

// drop removes ch from the registry if it is still the open channel for its key.
func (r *channelRegistry) drop(ch *clientChannel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.open[ch.key] == ch {
		delete(r.open, ch.key)
	}
}

type clientChannel struct {
	key          string
	conn         *serverConn
	r            *bufio.Reader
	capabilities uint32
	wm           sync.Mutex
	writeBy      time.Time
	mu           sync.Mutex
	next         uint32
	waiting      map[uint32]*callWaiter
	// closing is set when the channel takes no new calls: the receiver
	// retired it, it ran out of call ids, or it ended.
	closing bool
	ended   bool
}

type callWaiter struct {
	result chan callResult
	limit  uint32
	oneWay bool
}

type callResult struct {
	frame []byte
	err   error
}

// channels reports whether a call of length goes on a channel: the local
// platform dialer, an endpoint not known to predate channels or to serve one
// exchange per connection, and a frame below the channel's ceiling.
func (c FrameClient) channels(length int) bool {
	if c.Dialer != nil || c.noChannel || uint64(length) >= uint64(maxChannelFrame) {
		return false
	}
	key := c.poolKey()
	now := time.Now()
	return !channels.isOlder(key, now) && !frames.isSingle(key, now)
}

// channelCall makes one call on the endpoint's channel, opening it when none
// is open. errNoChannel sends the call to the older forms.
func (c FrameClient) channelCall(ctx context.Context, frame []byte, limit uint32, oneWay bool, timed func(int64) ([]byte, error)) ([]byte, error) {
	key := c.poolKey()
	asks := uint64(len(frame)) > uint64(limit)
	for attempt := 0; attempt < sessionAttempts; attempt++ {
		ch, plain, err := c.channel(ctx, key, asks)
		if err != nil {
			return nil, err
		}
		if plain != nil {
			return c.plainOnChannel(ctx, plain, frame, limit, oneWay, timed)
		}
		request := c.requestLimit(ch.capabilities)
		if uint64(len(frame)) > uint64(request) {
			return nil, errRequestTooLarge
		}
		send, err := timedFrame(ctx, frame, timed, ch.capabilities, timedLimit(frame, request, ch.capabilities))
		if err != nil {
			return nil, err
		}
		if uint64(len(send)) >= uint64(maxChannelFrame) {
			send = frame
		}
		reply, err := ch.call(ctx, send, limit, oneWay)
		if errors.Is(err, errUndispatched) {
			continue
		}
		return reply, err
	}
	return nil, ErrSessionProtocol
}

// plainOnChannel makes the call as one plain exchange on a connection whose
// receiver declined the channel.
func (c FrameClient) plainOnChannel(ctx context.Context, conn *serverConn, frame []byte, limit uint32, oneWay bool, timed func(int64) ([]byte, error)) ([]byte, error) {
	defer conn.Close()
	request := c.requestLimit(conn.capabilities)
	if uint64(len(frame)) > uint64(request) {
		return nil, errRequestTooLarge
	}
	send, err := timedFrame(ctx, frame, timed, conn.capabilities, timedLimit(frame, request, conn.capabilities))
	if err != nil {
		return nil, err
	}
	stop, err := conn.use(ctx)
	if err != nil {
		return nil, err
	}
	defer stop()
	if err := writeFrame(conn, send, request); err != nil {
		return nil, refusalAfterWriteError(ctx, conn, err, false)
	}
	if oneWay {
		return nil, waitFrameEOF(conn)
	}
	return readFrame(conn, limit)
}

// channel returns the endpoint's open channel, opening one when there is
// none. Concurrent first calls wait for one opening. A declined opening
// returns its connection for the opener's one plain exchange. asks is a
// request over the caller's own maximum, which needs an endpoint's answer.
func (c FrameClient) channel(ctx context.Context, key string, asks bool) (*clientChannel, *serverConn, error) {
	for {
		channels.mu.Lock()
		if ch := channels.open[key]; ch != nil {
			channels.mu.Unlock()
			return ch, nil, nil
		}
		if op := channels.opening[key]; op != nil {
			channels.mu.Unlock()
			select {
			case <-op.ready:
				if op.err != nil && !(asks && op.declined) {
					// The opener's failure is its own; this call decides
					// by the endpoint's answer or opens again.
					if errors.Is(op.err, errNoChannel) {
						return nil, nil, errNoChannel
					}
				}
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		op := &channelOpening{ready: make(chan struct{})}
		channels.opening[key] = op
		channels.mu.Unlock()
		ch, plain, err := c.openChannel(ctx, key)
		channels.mu.Lock()
		delete(channels.opening, key)
		if ch != nil {
			channels.open[key] = ch
		}
		channels.mu.Unlock()
		op.err = err
		if plain != nil {
			op.err, op.declined = errNoChannel, true
		}
		close(op.ready)
		if ch != nil {
			go ch.read()
		}
		return ch, plain, err
	}
}

// openChannel dials, authenticates the receiver when the client expects one,
// and sends the opening word.
func (c FrameClient) openChannel(ctx context.Context, key string) (*clientChannel, *serverConn, error) {
	conn, err := c.dialSession(ctx)
	if err != nil {
		return nil, nil, err
	}
	stop, err := conn.use(ctx)
	if err != nil {
		return nil, nil, errors.Join(err, conn.Close())
	}
	fail := func(err error) (*clientChannel, *serverConn, error) {
		stop()
		//unchecked: the connection carried no call
		conn.Close()
		return nil, nil, err
	}
	if err := writeFreshSessionHeader(ctx, conn, channelOpen); err != nil {
		return fail(err)
	}
	answer, n, err := readUint32(conn)
	switch {
	case err == nil && answer == proofRefusalHeader:
		return fail(readProofRefusal(conn))
	case helloClosedBeforeReply(ctx, n, err):
		channels.markOlder(key, time.Now())
		return fail(errNoChannel)
	case err != nil:
		return fail(err)
	case answer == sessionClosing:
		return fail(errUndispatched)
	case answer == sessionAccept, answer == sessionDecline, answer == sessionUnsupported:
		// A receiver that predates channels read the opening as an
		// oversized request, which it refuses without dispatching.
		channels.markOlder(key, time.Now())
		if answer == sessionUnsupported {
			frames.markSingle(key, time.Now())
		}
		return fail(errNoChannel)
	case answer&helloAnswered == 0 || answer&oneWayFlag != 0 && answer&sessionFlag != 0:
		return fail(ErrSessionProtocol)
	case answer&sessionFlag == 0:
		// Declined for now, or served once: this connection carries the
		// opener's call as one plain exchange.
		if answer&oneWayFlag != 0 {
			frames.markSingle(key, time.Now())
		}
		if !stop() {
			return fail(ctx.Err())
		}
		conn.capabilities = answer & capabilityMask
		return nil, conn, nil
	}
	if !stop() {
		return fail(ctx.Err())
	}
	if err := conn.Conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	conn.mu.Lock()
	// The channel serves later calls: the opening call's end stops nothing.
	conn.ctx = context.WithoutCancel(ctx)
	conn.Conn = channelNetIO(conn.Conn)
	conn.mu.Unlock()
	ch := &clientChannel{key: key, conn: conn, r: bufio.NewReaderSize(conn.Conn, channelInline+8),
		capabilities: answer & capabilityMask, waiting: map[uint32]*callWaiter{}}
	return ch, nil, nil
}

// call sends one request and waits for its reply, its cancellation or the
// channel's end. A cancelled call sends the cancel control and returns.
func (ch *clientChannel) call(ctx context.Context, frame []byte, limit uint32, oneWay bool) ([]byte, error) {
	w := &callWaiter{result: make(chan callResult, 1), limit: limit, oneWay: oneWay}
	word := sessionFlag | uint32(len(frame))
	if oneWay {
		word |= oneWayFlag
	}
	deadline, _ := ctx.Deadline()
	// A cancel gets the call's own budget for its write.
	var budget time.Duration
	if !deadline.IsZero() {
		budget = time.Until(deadline)
	}
	head, rest := frameParts(word, 0, frame)
	// Ids go on the wire in increasing order: the id is taken under the
	// write lock.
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
	binary.BigEndian.PutUint32(head[4:], id)
	n, err := ch.writeLocked(head, rest, deadline)
	ch.wm.Unlock()
	if err != nil {
		ch.forget(id)
		ch.end(err)
		if n == 0 && ctx.Err() == nil {
			// No byte reached the receiver.
			return nil, errUndispatched
		}
		return nil, err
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

// forget removes a waiting call and reports whether it was still waiting.
func (ch *clientChannel) forget(id uint32) bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	_, ok := ch.waiting[id]
	delete(ch.waiting, id)
	return ok
}

func (ch *clientChannel) cancel(id uint32, budget time.Duration) {
	var deadline time.Time
	if budget > 0 {
		deadline = time.Now().Add(budget)
	}
	//unchecked: a cancel that cannot be written ends the channel, whose receiver then ends the call
	ch.write(callCancel, id, nil, deadline)
}

// frameParts lays out a word, call id and body as one buffer. A body above
// channelInline stays where it is and follows an eight-byte head as a second
// write under the same lock, which saves copying it.
func frameParts(word, id uint32, body []byte) (head, rest []byte) {
	if len(body) > channelInline {
		head = make([]byte, 8)
		rest = body
	} else {
		head = make([]byte, 8+len(body))
		copy(head[8:], body)
	}
	binary.BigEndian.PutUint32(head, word)
	binary.BigEndian.PutUint32(head[4:], id)
	return head, rest
}

// write sends one word, call id and body in one write.
func (ch *clientChannel) write(word, id uint32, body []byte, deadline time.Time) (int, error) {
	ch.wm.Lock()
	defer ch.wm.Unlock()
	head, rest := frameParts(word, id, body)
	return ch.writeLocked(head, rest, deadline)
}

// writeLocked writes head and rest under the write lock the caller holds.
func (ch *clientChannel) writeLocked(head, rest []byte, deadline time.Time) (int, error) {
	if !deadline.IsZero() {
		deadline = deadline.Truncate(writeSlack).Add(writeSlack)
	}
	if !deadline.Equal(ch.writeBy) {
		if err := ch.conn.Conn.SetWriteDeadline(deadline); err != nil {
			return 0, err
		}
		ch.writeBy = deadline
	}
	n, err := ch.conn.Conn.Write(head)
	if err == nil && len(rest) > 0 {
		var more int
		more, err = ch.conn.Conn.Write(rest)
		n += more
	}
	return n, err
}

// end stops new calls, fails every waiting call with err and closes the
// connection.
func (ch *clientChannel) end(err error) {
	ch.mu.Lock()
	ch.closing, ch.ended = true, true
	waiting := ch.waiting
	ch.waiting = map[uint32]*callWaiter{}
	ch.mu.Unlock()
	channels.drop(ch)
	for _, w := range waiting {
		w.result <- callResult{err: err}
	}
	//unchecked: the channel is already ended for every call
	ch.conn.Close()
}

func (ch *clientChannel) deliver(id uint32, r callResult) {
	ch.mu.Lock()
	w := ch.waiting[id]
	delete(ch.waiting, id)
	drained := ch.closing && len(ch.waiting) == 0
	ch.mu.Unlock()
	if w != nil {
		w.result <- r
	}
	if drained {
		ch.end(io.EOF)
	}
}

// read is the channel's one reader.
func (ch *clientChannel) read() {
	var h [8]byte
	for {
		if _, err := io.ReadFull(ch.r, h[:]); err != nil {
			ch.end(err)
			return
		}
		word, id := binary.BigEndian.Uint32(h[:4]), binary.BigEndian.Uint32(h[4:])
		switch {
		case word == sessionClosing:
			ch.retired(id)
			continue
		case word == callEnded:
			ch.deliver(id, callResult{err: io.EOF})
			continue
		case word == proofRefusalHeader:
			refusal := readProofRefusal(ch.r)
			var proof *ProofRefusal
			if !errors.As(refusal, &proof) {
				ch.end(refusal)
				return
			}
			ch.deliver(id, callResult{err: refusal})
			continue
		case word == callRefused:
			refusal := readRequestRefusal(ch.r)
			if !completeRefusal(refusal) {
				ch.end(refusal)
				return
			}
			ch.deliver(id, callResult{err: refusal})
			continue
		case word&sessionFlag == 0 || word&oneWayFlag != 0:
			ch.end(ErrSessionProtocol)
			return
		}
		length := word & lengthMask
		ch.mu.Lock()
		w := ch.waiting[id]
		ch.mu.Unlock()
		var result callResult
		switch {
		case w == nil || w.oneWay && length != 0 || length > w.limit:
			// A cancelled call's reply, or one the call cannot take.
			if _, err := ch.r.Discard(int(length)); err != nil {
				ch.end(err)
				return
			}
			if w == nil {
				continue
			}
			result.err = ErrFrameTooLarge
			if w.oneWay {
				result.err = ErrUnexpectedResponse
			}
		case w.oneWay:
		default:
			result.frame = make([]byte, length)
			if _, err := io.ReadFull(ch.r, result.frame); err != nil {
				ch.end(err)
				return
			}
		}
		// A client that expects a server checks its evidence before it
		// takes each reply.
		if err := ch.conn.check(); err != nil {
			ch.end(err)
			return
		}
		ch.deliver(id, result)
	}
}

// retired handles the receiver's closing marker: calls after last were not
// dispatched and repeat on a new channel; earlier ones still get replies.
func (ch *clientChannel) retired(last uint32) {
	ch.mu.Lock()
	ch.closing = true
	var undispatched []*callWaiter
	for id, w := range ch.waiting {
		if id > last {
			undispatched = append(undispatched, w)
			delete(ch.waiting, id)
		}
	}
	drained := len(ch.waiting) == 0
	ch.mu.Unlock()
	channels.drop(ch)
	for _, w := range undispatched {
		w.result <- callResult{err: errUndispatched}
	}
	if drained {
		ch.end(io.EOF)
	}
}

// closeChannels ends every open channel. Tests use it between cases.
func closeChannels() {
	channels.mu.Lock()
	open := make([]*clientChannel, 0, len(channels.open))
	for _, ch := range channels.open {
		open = append(open, ch)
	}
	channels.mu.Unlock()
	for _, ch := range open {
		ch.end(net.ErrClosed)
	}
}
