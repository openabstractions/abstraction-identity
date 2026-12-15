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

// ErrRequestBusy is the receiver's refusal with reason number 2: it
// dispatched nothing, and the caller may send the request again. The
// receiver answers it when it holds as many request bytes as it allows this
// caller or all callers, and when a whole request fails its recheck before
// dispatch; the receiver's log names the cause.
var ErrRequestBusy = errors.New("listen: the receiver did not take the request; send it again")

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
type RequestCaller struct {
	kind, account, program string
	// unproven marks a caller whose program could not be proven, named by
	// its process.
	unproven bool
}

// shared is the account entry all unproven callers of caller's account
// share, or the zero caller for a proven one.
func (c RequestCaller) shared() (RequestCaller, bool) {
	if !c.unproven {
		return RequestCaller{}, false
	}
	return RequestCaller{kind: c.kind, account: c.account, program: "unproven"}, true
}

// CallerOf is the local caller a peer was verified as. A caller whose program
// is unproven is its process; all unproven processes of one account also
// share one account bound, so more processes bring no more room.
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
	if c.program == "" {
		proc, err := p.Process.AtLeast(identity.ProofPID)
		c.program = unprovenProgram(proc, err)
		c.unproven = c.program != ""
	}
	return c
}

// unprovenProgram names a caller whose program is unproven by its process:
// the pid and the process's start time. A process OA could not open names
// nothing, and such callers share one count per account.
func unprovenProgram(proc identity.Process, err error) string {
	if err != nil || proc.StartTime.IsZero() {
		return ""
	}
	return "process:" + strconv.Itoa(proc.PID) + ":" + strconv.FormatInt(proc.StartTime.UnixNano(), 10)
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
	// reclaimers free kept bytes a request needs (Keep).
	reclaimers map[*reclaimer]struct{}
}

// Shortage says which counts refuse a request or a Keep now.
type Shortage struct {
	Own     bool // the caller's own share (its process, for an unproven caller)
	Account bool // the shared share of an unproven caller's account
	Total   bool // the table's total
}

// Need is what a reclaimer frees room for: the caller, and for a Keep the
// bytes it asks to keep, zero for a request.
type Need struct {
	Caller RequestCaller
	Keep   int64 // the bytes a Keep asks to keep, zero for a request
}

// reclaimer is one AddReclaimer registration.
type reclaimer struct {
	reclaim func(need Need, short func() Shortage)
}

// AddReclaimer has the table call reclaim while a request or a Keep is
// short: reclaim frees bytes its owner keeps until short reports nothing
// short, or nothing it keeps would make room. Kept bytes never hold a request
// up. reclaim runs without the table's lock and may release kept bytes.
// remove ends the registration.
func (t *RequestTable) AddReclaimer(reclaim func(need Need, short func() Shortage)) (remove func()) {
	r := &reclaimer{reclaim: reclaim}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.reclaimers == nil {
		t.reclaimers = map[*reclaimer]struct{}{}
	}
	t.reclaimers[r] = struct{}{}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		delete(t.reclaimers, r)
	}
}

// Keep counts n bytes that caller keeps between calls, to the byte. They
// count as requests do, against the caller's share, its unproven account's
// and the table's total. A Keep that is short runs the reclaimers as a
// request does. Keep pairs with Take and returns the same release.
func (t *RequestTable) Keep(caller RequestCaller, n int64) (release func(), err error) {
	if n <= 0 {
		return func() {}, nil
	}
	return t.claim(caller, n, true)
}

// shortage reports what refuses n more bytes of caller now.
func (t *RequestTable) shortage(caller RequestCaller, n int64) func() Shortage {
	return func() Shortage {
		t.mu.Lock()
		defer t.mu.Unlock()
		return Shortage{Own: n > t.perCaller-t.callers[caller], Account: !unprovenBytes.fits(caller, n), Total: n > t.all-t.held}
	}
}

// UnprovenAccount is the account share that an unproven caller's bytes also
// count in.
func (c RequestCaller) UnprovenAccount() (account RequestCaller, ok bool) {
	return c.shared()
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
	return t.claim(caller, n, false)
}

// claim counts n bytes of caller, a Keep's when keep, and runs the
// reclaimers once when they do not fit.
func (t *RequestTable) claim(caller RequestCaller, n int64, keep bool) (release func(), err error) {
	release, err = t.grant(caller, n)
	if !errors.Is(err, ErrRequestBusy) {
		return release, err
	}
	t.mu.Lock()
	reclaimers := make([]*reclaimer, 0, len(t.reclaimers))
	for r := range t.reclaimers {
		reclaimers = append(reclaimers, r)
	}
	t.mu.Unlock()
	if len(reclaimers) == 0 {
		return nil, err
	}
	need := Need{Caller: caller}
	if keep {
		need.Keep = n
	}
	short := t.shortage(caller, n)
	for _, r := range reclaimers {
		r.reclaim(need, short)
	}
	return t.grant(caller, n)
}

// grant counts n bytes of caller when they fit now.
func (t *RequestTable) grant(caller RequestCaller, n int64) (release func(), err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n > t.perCaller {
		return nil, ErrFrameTooLarge
	}
	if n > t.all-t.held || n > t.perCaller-t.callers[caller] || !unprovenBytes.take(caller, n) {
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
			unprovenBytes.give(caller, n)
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
	// Each read of the discard and of the close runs under the idle clock.
	idle := func() {}
	if d, ok := c.(interface{ SetReadDeadline(time.Time) error }); ok {
		idle = func() {
			//unchecked: a connection that cannot take a deadline fails its read instead
			d.SetReadDeadline(time.Now().Add(IOIdle()))
		}
	}
	var step [32 << 10]byte
	for left := int64(n); left > 0; {
		idle()
		got, err := c.Read(step[:min(left, int64(len(step)))])
		left -= int64(got)
		if err != nil {
			if errors.Is(err, io.EOF) && left > 0 {
				err = io.ErrUnexpectedEOF
			}
			if left > 0 {
				return err
			}
		}
	}
	idle()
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

// unprovenAccounts is the bound all unproven callers of one account share,
// across every table and held call of this process: one verified caller's
// worth.
type unprovenAccounts struct {
	perAccount int64
	mu         sync.Mutex
	held       map[RequestCaller]int64
	// freed is closed and replaced whenever bytes are given back.
	freed chan struct{}
}

func newUnprovenAccounts(perAccount int64) *unprovenAccounts {
	return &unprovenAccounts{perAccount: perAccount, held: map[RequestCaller]int64{}, freed: make(chan struct{})}
}

var unprovenBytes = newUnprovenAccounts(callerRequestBytes)

// freedNow is the channel the next give closes.
func (u *unprovenAccounts) freedNow() <-chan struct{} {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.freed
}

// take counts n bytes of caller against its account's unproven bound and
// reports whether they fit. A proven caller always fits and counts nothing.
func (u *unprovenAccounts) take(caller RequestCaller, n int64) bool {
	shared, unproven := caller.shared()
	if !unproven {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.held[shared]+n > u.perAccount {
		return false
	}
	u.held[shared] += n
	return true
}

// fits reports whether n more bytes of caller fit its unproven account.
func (u *unprovenAccounts) fits(caller RequestCaller, n int64) bool {
	shared, unproven := caller.shared()
	if !unproven {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.held[shared]+n <= u.perAccount
}

// give ends a take of n bytes.
func (u *unprovenAccounts) give(caller RequestCaller, n int64) {
	shared, unproven := caller.shared()
	if !unproven {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.held[shared] -= n; u.held[shared] <= 0 {
		delete(u.held, shared)
	}
	close(u.freed)
	u.freed = make(chan struct{})
}

// CallerShareBytes is the caller's share: the most one caller's large
// requests may hold together.
func (t *RequestTable) CallerShareBytes() int64 { return t.perCaller }
