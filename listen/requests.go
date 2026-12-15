package listen

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strconv"
	"sync"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/fileid"
	api "github.com/openabstractions/abstraction-identity/go/abstraction/identity/api"
	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
)

// An endpoint may accept requests above DefaultMaxFrame. It states the size in
// its capability answer, counts every such request against its caller before it
// allocates, and refuses one it cannot take with a control that says the call
// was never dispatched.

// MaxRequestFrame is the largest request an endpoint may state.
const MaxRequestFrame = uint32(api.IPCRequestMaxFrame)

const (
	// callerRequestBytes bounds the large requests one caller holds, and
	// allRequestBytes those of every caller together.
	callerRequestBytes = 128 << 20
	allRequestBytes    = 256 << 20
	// requestStep is the first buffer of a large request. The buffer then
	// grows as bytes arrive.
	requestStep = 1 << 20
	// smallRequestWeight is the largest weight a request of up to
	// DefaultMaxFrame has without being counted.
	smallRequestWeight = 16 << 20

	callRefused           = uint32(framing.ControlCallRefused)
	capabilityRequestMask = uint32(framing.CapabilityRequestMask)
	reasonTooLarge        = uint32(1)
	reasonBusy            = uint32(2)
)

// ErrRequestBusy means the receiver already holds as many large requests as it
// allows this caller, or all callers. The call was never dispatched.
var ErrRequestBusy = errors.New("listen: receiver holds too many request bytes")

// ErrRequestRefusalProtocol is a refusal control with an unknown reason.
var ErrRequestRefusalProtocol = errors.New("listen: malformed request refusal")

// requestRefusal is the receiver's own answer, so its outcome is certain.
type requestRefusal struct{ reason error }

func (r *requestRefusal) Error() string { return r.reason.Error() + " (refused by the receiver)" }
func (r *requestRefusal) Unwrap() error { return r.reason }

// Is reports ErrRequestNotSent too: the receiver dispatched nothing.
func (r *requestRefusal) Is(target error) bool { return target == ErrRequestNotSent }

// errRequestTooLarge refuses a request before any of it is written.
var errRequestTooLarge = fmt.Errorf("%w: %w", ErrRequestNotSent, ErrFrameTooLarge)

// requestCapability is the capability bits that state max, rounded down to a
// power of two. A size that is not above DefaultMaxFrame states nothing.
func requestCapability(max uint32) uint32 {
	if max <= DefaultMaxFrame {
		return 0
	}
	n := uint32(bits.Len32(min(max, MaxRequestFrame)) - 1)
	if uint32(1)<<n <= DefaultMaxFrame {
		return 0
	}
	return n << uint32(framing.CapabilityRequestShift)
}

// statedRequest is the largest request a capability answer states, or zero. A
// stated size below DefaultMaxFrame reads as DefaultMaxFrame, which every
// endpoint accepts, and one above the channel's ceiling as that ceiling.
func statedRequest(capabilities uint32) uint32 {
	n := capabilities & capabilityRequestMask >> uint32(framing.CapabilityRequestShift)
	if n == 0 {
		return 0
	}
	return uint32(min(max(uint64(1)<<n, uint64(DefaultMaxFrame)), uint64(maxChannelFrame-1)))
}

// RequestCaller names who holds large requests: a verified account and program
// across all its processes, or a paired key.
type RequestCaller struct{ kind, account, program string }

// CallerOf is the local caller a peer was verified as. Callers whose program
// is unproven share one count per account.
func CallerOf(p *identity.Peer) RequestCaller {
	c := RequestCaller{kind: "local"}
	if u, err := p.User.AtLeast(identity.ProofPID); err == nil {
		c.account = u.Kind + ":" + u.SID
		if u.Kind == "posix" {
			c.account = u.Kind + ":" + strconv.Itoa(u.UID)
		}
	}
	if path, err := p.Path.AtLeast(identity.ProofPID); err == nil {
		if c.program = fileid.ProgramKey(path); c.program == "" {
			c.program = fileid.PathNameKey(path)
		}
	}
	return c
}

// PairedCaller is the remote caller that authenticated with a paired key.
func PairedCaller(key string) RequestCaller { return RequestCaller{kind: "paired", account: key} }

// RequestTable counts the bytes of requests above DefaultMaxFrame that a
// process holds. Every endpoint and gateway of one process shares one table.
type RequestTable struct {
	perCaller, all int64
	mu             sync.Mutex
	held           int64
	callers        map[RequestCaller]int64
}

// NewRequestTable constructs a table with the contract's bounds.
func NewRequestTable() *RequestTable { return newRequestTable(callerRequestBytes, allRequestBytes) }

func newRequestTable(perCaller, all int64) *RequestTable {
	return &RequestTable{perCaller: perCaller, all: all, callers: map[RequestCaller]int64{}}
}

// Take counts one request of n bytes before anything is allocated for it.
// Requests of up to DefaultMaxFrame are never counted and never refused. The
// caller runs release once the request's content is dropped; release is
// idempotent. Over one caller's whole share Take returns ErrFrameTooLarge, and
// over what is free now ErrRequestBusy; both count nothing.
func (t *RequestTable) Take(caller RequestCaller, n int64) (release func(), err error) {
	if n <= int64(DefaultMaxFrame) {
		return func() {}, nil
	}
	return t.take(caller, n)
}

func (t *RequestTable) take(caller RequestCaller, n int64) (release func(), err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n > t.perCaller {
		return nil, ErrFrameTooLarge
	}
	if n > t.all-t.held || n > t.perCaller-t.callers[caller] {
		return nil, ErrRequestBusy
	}
	t.held += n
	t.callers[caller] += n
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.held -= n
			if t.callers[caller] -= n; t.callers[caller] == 0 {
				delete(t.callers, caller)
			}
		})
	}, nil
}

// requestSizer is a connection whose client read a stated request size.
type requestSizer interface {
	requestSize() (stated uint32, table *RequestTable)
}

// readGrowing reads n bytes into a buffer that never exceeds twice what has
// arrived, starting at one step.
func readGrowing(r io.Reader, n uint32) ([]byte, error) {
	frame := make([]byte, 0, min(n, requestStep))
	for uint64(len(frame)) < uint64(n) {
		if len(frame) == cap(frame) {
			grown := make([]byte, len(frame), min(2*uint64(cap(frame)), uint64(n)))
			copy(grown, frame)
			frame = grown
		}
		got, err := io.ReadFull(r, frame[len(frame):cap(frame)])
		frame = frame[:len(frame)+got]
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return frame, nil
}

func refusalReason(err error) uint32 {
	if errors.Is(err, ErrRequestBusy) {
		return reasonBusy
	}
	return reasonTooLarge
}

// sendRequestRefusal answers a single exchange or session whose declared n
// body bytes are still unread. It discards them, so the client finishes its
// write and reads the refusal, and waits for the client to close.
func sendRequestRefusal(c Conn, n uint32, reason error) error {
	var w io.Writer = c
	if s, ok := c.(*sessionCall); ok {
		w = s.refusing()
	}
	var b [8]byte
	binary.BigEndian.PutUint32(b[:4], callRefused)
	binary.BigEndian.PutUint32(b[4:], refusalReason(reason))
	if _, err := w.Write(b[:]); err != nil {
		return err
	}
	if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
		return err
	}
	return waitFrameEOF(c)
}

func readRequestRefusal(r io.Reader) error {
	reason, _, err := readUint32(r)
	if err != nil {
		return err
	}
	switch reason {
	case reasonTooLarge:
		return &requestRefusal{ErrFrameTooLarge}
	case reasonBusy:
		return &requestRefusal{ErrRequestBusy}
	}
	return fmt.Errorf("%w: reason %d", ErrRequestRefusalProtocol, reason)
}

// readRefusal reads the rest of a terminal refusal control. ok is false for
// any other header, of which it reads nothing more.
func readRefusal(header uint32, r io.Reader) (refusal error, ok bool) {
	switch header {
	case proofRefusalHeader:
		return readProofRefusal(r), true
	case callRefused:
		return readRequestRefusal(r), true
	}
	return nil, false
}

// completeRefusal reports a refusal whose every byte was read and understood.
func completeRefusal(err error) bool {
	var proof *ProofRefusal
	var request *requestRefusal
	return errors.As(err, &proof) || errors.As(err, &request)
}

// defaultFrame reports a client whose caller set no maximum of its own.
func (c FrameClient) defaultFrame() bool { return c.MaxFrame == 0 || c.MaxFrame == c.defaultMax }

// requestLimit is the largest request this client sends to an endpoint that
// answered capabilities. The caller's own maximum always applies.
func (c FrameClient) requestLimit(capabilities uint32) uint32 {
	own, stated := frameLimit(c.MaxFrame), statedRequest(capabilities)
	switch {
	case stated == 0:
		if c.defaultFrame() {
			return min(own, DefaultMaxFrame)
		}
		return own
	case c.defaultFrame():
		return stated
	}
	return min(own, stated)
}

// asks reports whether a request over the client's own maximum goes to the
// endpoint's answer for its limit: only a caller that set no maximum asks.
func (c FrameClient) asks(length int) bool {
	return c.Dialer == nil && !c.noChannel && c.defaultFrame() && uint64(length) < uint64(maxChannelFrame)
}

// timedLimit bounds the form of frame that carries timeout_ms. The member
// never moves a request over DefaultMaxFrame, where it would be counted.
func timedLimit(frame []byte, limit, capabilities uint32) uint32 {
	if statedRequest(capabilities) != 0 && uint64(len(frame)) <= uint64(DefaultMaxFrame) {
		return min(limit, DefaultMaxFrame)
	}
	return limit
}

// discard reads past a body no call takes. A large one gets its own full idle
// limit to arrive.
func (c *channelSession) discard(n uint32) error {
	if n > DefaultMaxFrame {
		if err := c.s.pc.SetReadDeadline(c.idleDeadline()); err != nil {
			return err
		}
	}
	_, err := io.CopyN(io.Discard, c.r, int64(n))
	return err
}

// refuseRequest answers this call with the request refusal control. The
// channel continues: its reader discards the body once the call closes.
func (k *channelCall) refuseRequest(reason error) error {
	k.mu.Lock()
	if k.closed || k.replied {
		k.mu.Unlock()
		return net.ErrClosed
	}
	k.replied = true
	deadline := k.deadline
	k.mu.Unlock()
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], refusalReason(reason))
	return k.c.write(callRefused, k.id, word[:], deadline)
}

func (k *channelCall) requestSize() (uint32, *RequestTable) {
	return statedRequest(k.c.s.capabilities), k.c.s.l.opts.Requests
}

// streamDeadline moves the connection's read deadline while this call is
// reading its own large body. The caller holds k.mu.
func (k *channelCall) streamDeadline(t time.Time) error {
	if k.length <= DefaultMaxFrame {
		return nil
	}
	select {
	case <-k.bodyRead:
		return nil
	default:
		return k.c.s.pc.SetReadDeadline(t)
	}
}

func (c *sessionCall) requestSize() (uint32, *RequestTable) {
	return statedRequest(c.s.capabilities), c.s.l.opts.Requests
}

// refusing breaks the session and returns its connection, whose reply framing
// a control bypasses.
func (c *sessionCall) refusing() io.Writer {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.broken = true
	return c.s.pc
}

func (c *replayConn) requestSize() (uint32, *RequestTable) { return c.stated, c.table }

// readingGate lets one caller read at most CallerShare requests at once. A
// further request of that caller waits, unread, until one of its requests is
// whole.
type readingGate struct {
	mu      sync.Mutex
	callers map[RequestCaller]*readingSlots
}

type readingSlots struct {
	slots chan struct{}
	users int
}

var requestReading = readingGate{callers: map[RequestCaller]*readingSlots{}}

// enter waits for one of caller's reading slots. It returns ctx's error if
// ctx ends first; otherwise leave gives the slot back and is idempotent.
func (g *readingGate) enter(ctx context.Context, caller RequestCaller) (leave func(), err error) {
	g.mu.Lock()
	s := g.callers[caller]
	if s == nil {
		s = &readingSlots{slots: make(chan struct{}, CallerShare())}
		g.callers[caller] = s
	}
	s.users++
	g.mu.Unlock()
	done := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if s.users--; s.users == 0 {
			delete(g.callers, caller)
		}
	}
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		done()
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-s.slots
			done()
		})
	}, nil
}
