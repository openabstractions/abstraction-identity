//go:build darwin && cgo

package identity

/*
#cgo CFLAGS: -std=c17 -fblocks
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include "xpc_native.h"
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"
)

type XPCListener struct {
	mu      sync.Mutex
	calls   sync.WaitGroup
	native  *C.oa_xpc_listener
	closing bool
}
type XPCRequest struct {
	mu        sync.Mutex
	calls     sync.WaitGroup
	native    *C.oa_xpc_request
	frame     []byte
	done      chan struct{}
	closing   bool
	closeOnce sync.Once
}
type XPCClient struct {
	mu      sync.Mutex
	calls   sync.WaitGroup
	native  *C.oa_xpc_client
	closing bool
	// instance is the server process instance ConfirmServerInstance proved;
	// every later reply is checked against it (ID-M8). Nil until then.
	instance *Process
}

// XPCProofRefusal is the receiver's fixed policy refusal. It does not report
// the caller evidence the receiver observed.
type XPCProofRefusal struct {
	Attribute uint8
	Required  Proof
}

func (e *XPCProofRefusal) Error() string        { return "identity: XPC receiver refused caller proof" }
func (e *XPCProofRefusal) Is(target error) bool { return target == ErrNotProven }

func xpcError(status C.oa_xpc_status) error {
	switch status {
	case C.OA_XPC_OK:
		return nil
	case C.OA_XPC_CLOSED:
		return net.ErrClosed
	case C.OA_XPC_TIMEOUT:
		return context.DeadlineExceeded
	case C.OA_XPC_CANCELLED:
		return context.Canceled
	case C.OA_XPC_INVALID_ARGUMENT:
		return fmt.Errorf("identity: XPC invalid argument")
	case C.OA_XPC_UNTRUSTED:
		return fmt.Errorf("%w: XPC peer", ErrNoBinding)
	case C.OA_XPC_PROTOCOL:
		return errors.New("identity: XPC protocol violation")
	case C.OA_XPC_UNAVAILABLE:
		return errors.New("identity: authenticated XPC requires macOS 12 or later")
	case C.OA_XPC_CALLER_PROOF_UNMET:
		return &XPCProofRefusal{}
	case C.OA_XPC_TOO_LARGE:
		return ErrXPCTooLarge
	default:
		return errors.New("identity: XPC system failure")
	}
}

// xpcWhyLength holds a refused server proof's condition and two program
// paths of at most PATH_MAX (1024 on macOS).
const xpcWhyLength = 2*1024 + 128

// xpcServerError is xpcError for a client open, carrying the condition a
// refused server proof failed.
func xpcServerError(status C.oa_xpc_status, why *[xpcWhyLength]C.char) error {
	err := xpcError(status)
	if status == C.OA_XPC_UNTRUSTED && why[0] != 0 {
		return fmt.Errorf("%w: %s", err, C.GoString(&why[0]))
	}
	return err
}

func OpenXPCListener(service string, maxFrame uint32) (*XPCListener, error) {
	if service == "" || strings.IndexByte(service, 0) >= 0 || maxFrame == 0 {
		return nil, errors.New("identity: invalid XPC listener arguments")
	}
	name := C.CString(service)
	defer C.free(unsafe.Pointer(name))
	var native *C.oa_xpc_listener
	if err := xpcError(C.oa_xpc_listener_open(name, C.size_t(maxFrame), &native)); err != nil {
		return nil, err
	}
	l := &XPCListener{native: native}
	runtime.SetFinalizer(l, (*XPCListener).Close)
	return l, nil
}

// OpenXPCHandoffListener opens an anonymous XPC listener and hands its
// endpoint to the runtime's Mach service under id (macOS ruling A4). The
// listener then admits only the parent process under this effective user, and
// the runtime's reply must come from that process.
func OpenXPCHandoffListener(ctx context.Context, service, id string, maxFrame uint32) (*XPCListener, error) {
	if service == "" || id == "" || strings.IndexByte(service, 0) >= 0 || strings.IndexByte(id, 0) >= 0 || maxFrame == 0 {
		return nil, errors.New("identity: invalid XPC handoff arguments")
	}
	// The parent-exit watch is armed before the endpoint leaves, so the
	// parent this listener admits stays the runtime until this process exits
	// (ID-M7; ruling 2026-12-05, provider runtime leaf).
	handoffParent.Do(func() { handoffParent.err = watchParent(os.Getppid()) })
	if handoffParent.err != nil {
		return nil, fmt.Errorf("identity: XPC handoff: %w", handoffParent.err)
	}
	var native *C.oa_xpc_listener
	if err := xpcError(C.oa_xpc_listener_open_anonymous(C.size_t(maxFrame), &native)); err != nil {
		return nil, err
	}
	l := &XPCListener{native: native}
	runtime.SetFinalizer(l, (*XPCListener).Close)
	name, handoff := C.CString(service), C.CString(id)
	defer C.free(unsafe.Pointer(name))
	defer C.free(unsafe.Pointer(handoff))
	token, release, err := xpcCancellation(ctx)
	if err != nil {
		l.Close()
		return nil, err
	}
	defer release()
	if err := xpcError(C.oa_xpc_listener_handoff(native, name, handoff, xpcDeadline(ctx), token)); err != nil {
		l.Close()
		return nil, fmt.Errorf("identity: XPC handoff to the runtime: %w", err)
	}
	return l, nil
}

// handoffParent arms one parent-exit watch per process for handoffs.
var handoffParent struct {
	sync.Once
	err error
}

// ExpectXPCHandoff lets this process's XPC listeners take a handoff under id
// from program, once StartedXPCHandoff names the child (ID-M7). Handoffs
// under any other id, or from any other sender, are refused.
func ExpectXPCHandoff(id, program string) error {
	if id == "" || program == "" || strings.IndexByte(id, 0) >= 0 || strings.IndexByte(program, 0) >= 0 {
		return errors.New("identity: invalid XPC handoff id")
	}
	text, path := C.CString(id), C.CString(program)
	defer C.free(unsafe.Pointer(text))
	defer C.free(unsafe.Pointer(path))
	return xpcError(C.oa_xpc_handoff_expect(text, path))
}

// StartedXPCHandoff names the child the runtime started under id.
func StartedXPCHandoff(id string, child Process) error {
	pid := child.PID
	if id == "" || strings.IndexByte(id, 0) >= 0 || pid <= 1 || pid > int(^uint32(0)>>1) {
		return errors.New("identity: invalid XPC handoff child")
	}
	text := C.CString(id)
	defer C.free(unsafe.Pointer(text))
	return xpcError(C.oa_xpc_handoff_started(text, C.int32_t(pid)))
}

// ForgetXPCHandoff drops id when its child has exited.
func ForgetXPCHandoff(id string) {
	if id == "" || strings.IndexByte(id, 0) >= 0 {
		return
	}
	text := C.CString(id)
	defer C.free(unsafe.Pointer(text))
	C.oa_xpc_handoff_forget(text)
}

// OpenXPCHandoffClient waits within ctx for the endpoint handed under id,
// requires its sender to be expectedProgram under expectedEUID, and opens
// the ordinary bootstrap against it.
func OpenXPCHandoffClient(ctx context.Context, id, expectedProgram string, expectedEUID uint32, maxReply uint32) (*XPCClient, error) {
	if id == "" || expectedProgram == "" || strings.IndexByte(id, 0) >= 0 || strings.IndexByte(expectedProgram, 0) >= 0 {
		return nil, errors.New("identity: invalid XPC handoff client arguments")
	}
	text, program := C.CString(id), C.CString(expectedProgram)
	defer C.free(unsafe.Pointer(text))
	defer C.free(unsafe.Pointer(program))
	token, release, err := xpcCancellation(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	var native *C.oa_xpc_client
	var why [xpcWhyLength]C.char
	if err := xpcServerError(C.oa_xpc_client_open_handoff(text, program, C.uint32_t(expectedEUID), C.size_t(maxReply), xpcDeadline(ctx), token, &native, &why[0], xpcWhyLength), &why); err != nil {
		return nil, err
	}
	client := &XPCClient{native: native}
	runtime.SetFinalizer(client, (*XPCClient).Close)
	return client, nil
}

func (l *XPCListener) acquire() (*C.oa_xpc_listener, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing || l.native == nil {
		return nil, false
	}
	l.calls.Add(1)
	return l.native, true
}
func (l *XPCListener) Accept() (*XPCRequest, error) {
	nativeListener, ok := l.acquire()
	if !ok {
		return nil, net.ErrClosed
	}
	defer l.calls.Done()
	var native *C.oa_xpc_request
	if err := xpcError(C.oa_xpc_listener_next(nativeListener, 0, nil, &native)); err != nil {
		return nil, err
	}
	var data unsafe.Pointer
	var length C.size_t
	if err := xpcError(C.oa_xpc_request_bytes(native, &data, &length)); err != nil {
		C.oa_xpc_request_free(native)
		return nil, err
	}
	if uint64(length) > uint64(^uint32(0)>>1) {
		C.oa_xpc_request_free(native)
		return nil, errors.New("identity: XPC request exceeds Go copy limit")
	}
	r := &XPCRequest{native: native, frame: C.GoBytes(data, C.int(length)), done: make(chan struct{})}
	r.calls.Add(1)
	go func() { defer r.calls.Done(); C.oa_xpc_request_wait(native, 0, nil); r.closeDone() }()
	runtime.SetFinalizer(r, (*XPCRequest).Close)
	return r, nil
}
func (l *XPCListener) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		l.calls.Wait()
		return nil
	}
	l.closing = true
	native := l.native
	if native != nil {
		C.oa_xpc_listener_close(native)
	}
	l.mu.Unlock()
	l.calls.Wait()
	l.mu.Lock()
	if l.native != nil {
		C.oa_xpc_listener_free(l.native)
		l.native = nil
	}
	l.mu.Unlock()
	runtime.SetFinalizer(l, nil)
	return nil
}
func (r *XPCRequest) closeDone() { r.closeOnce.Do(func() { close(r.done) }) }
func (r *XPCRequest) acquire() (*C.oa_xpc_request, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.native == nil {
		return nil, false
	}
	r.calls.Add(1)
	return r.native, true
}
func (r *XPCRequest) Frame() []byte         { return append([]byte(nil), r.frame...) }
func (r *XPCRequest) Done() <-chan struct{} { return r.done }
func (r *XPCRequest) Reply(frame []byte) error {
	native, ok := r.acquire()
	if !ok {
		return net.ErrClosed
	}
	defer r.calls.Done()
	var p unsafe.Pointer
	if len(frame) > 0 {
		p = unsafe.Pointer(&frame[0])
	}
	err := xpcError(C.oa_xpc_request_reply(native, p, C.size_t(len(frame))))
	runtime.KeepAlive(r)
	return err
}
func (r *XPCRequest) RefuseUnmetProof(attribute uint8, required Proof) error {
	native, ok := r.acquire()
	if !ok {
		return net.ErrClosed
	}
	defer r.calls.Done()
	err := xpcError(C.oa_xpc_request_refuse_unmet_proof(native, C.uint8_t(attribute), C.uint8_t(required)))
	runtime.KeepAlive(r)
	return err
}
func (r *XPCRequest) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		r.calls.Wait()
		return nil
	}
	r.closing = true
	native := r.native
	if native != nil {
		C.oa_xpc_request_cancel(native)
	}
	r.mu.Unlock()
	r.calls.Wait()
	r.mu.Lock()
	if r.native != nil {
		C.oa_xpc_request_free(r.native)
		r.native = nil
	}
	r.mu.Unlock()
	r.closeDone()
	runtime.SetFinalizer(r, nil)
	return nil
}

type xpcBinder struct{ request *XPCRequest }

func (b *xpcBinder) recheck() error {
	if b.request == nil {
		return net.ErrClosed
	}
	native, ok := b.request.acquire()
	if !ok {
		return net.ErrClosed
	}
	defer b.request.calls.Done()
	if C.oa_xpc_request_active(native) == 0 {
		return net.ErrClosed
	}
	runtime.KeepAlive(b.request)
	return nil
}
func (b *xpcBinder) alive() (bool, error) {
	if err := b.recheck(); err != nil {
		return false, err
	}
	return true, nil
}
func (b *xpcBinder) release() error { return nil }

func xpcProcessError(status C.oa_xpc_status, security C.int32_t) error {
	if status == C.OA_XPC_OCCURRENCE_ENDED {
		return ErrPeerGone
	}
	if status == C.OA_XPC_SYSTEM {
		return fmt.Errorf("identity: retained XPC occurrence: Security OSStatus %d", int32(security))
	}
	return xpcError(status)
}

func (b *xpcBinder) retainProcess() (binder, error) {
	if b.request == nil {
		return nil, net.ErrClosed
	}
	native, ok := b.request.acquire()
	if !ok {
		return nil, net.ErrClosed
	}
	defer b.request.calls.Done()
	var process *C.oa_xpc_process
	var security C.int32_t
	status := C.oa_xpc_request_retain_process(native, &process, &security)
	runtime.KeepAlive(b.request)
	if err := xpcProcessError(status, security); err != nil {
		return nil, err
	}
	return &xpcProcessPin{native: process}, nil
}

// xpcProcessPin owns one dynamic code occurrence. bindingState serializes its
// checks/duplicate acquisitions against release. It never holds the request,
// connection or a PID lookup path.
type xpcProcessPin struct{ native *C.oa_xpc_process }

func (p *xpcProcessPin) status() (C.oa_xpc_status, C.int32_t) {
	var security C.int32_t
	status := C.oa_xpc_process_check(p.native, &security)
	return status, security
}
func (p *xpcProcessPin) recheck() error {
	status, security := p.status()
	// Exit and exec both end this captured occurrence. Peer remains its
	// historical capture; active authority always requires Alive as well.
	if status == C.OA_XPC_OCCURRENCE_ENDED {
		return nil
	}
	return xpcProcessError(status, security)
}
func (p *xpcProcessPin) alive() (bool, error) {
	status, security := p.status()
	if status == C.OA_XPC_OCCURRENCE_ENDED {
		return false, nil
	}
	if err := xpcProcessError(status, security); err != nil {
		return false, err
	}
	return true, nil
}
func (p *xpcProcessPin) retainedAlive() (bool, error) { return p.alive() }

func (p *xpcProcessPin) retainProcess() (binder, error) {
	var process *C.oa_xpc_process
	var security C.int32_t
	status := C.oa_xpc_process_retain(p.native, &process, &security)
	if err := xpcProcessError(status, security); err != nil {
		return nil, err
	}
	return &xpcProcessPin{native: process}, nil
}
func (p *xpcProcessPin) release() error {
	C.oa_xpc_process_free(p.native)
	p.native = nil
	return nil
}

func xpcCeiling() (Limits, error) {
	if C.oa_xpc_available() == 0 {
		return Limits{}, fmt.Errorf("%w: XPC requires macOS 12 or newer", ErrUnsupportedConn)
	}
	return xpcLimits(), nil
}

// BindMessage binds the sender of one received message [ID-B4], the name a
// per-message binding takes on every platform (identity corpus N1). On macOS
// the message is an XPC request, and BindMessage is BindXPCRequest, which
// keeps its name as the macOS form.
func BindMessage(request *XPCRequest) (*Binding, error) { return BindXPCRequest(request) }

// BindXPCRequest builds identity only from the native core's validation of this
// exact received XPC dictionary. Callers cannot supply identity field values.
func BindXPCRequest(request *XPCRequest) (*Binding, error) {
	if request == nil {
		return nil, ErrNoBinding
	}
	native, ok := request.acquire()
	if !ok {
		return nil, ErrNoBinding
	}
	defer request.calls.Done()
	var observed C.oa_xpc_identity
	if err := xpcError(C.oa_xpc_request_identity(native, &observed)); err != nil {
		return nil, err
	}
	runtime.KeepAlive(request)
	coherent := observed.connection_principal_message_coherent != 0
	principalProof, processProof := ProofPID, ProofPID
	note := "the connection credentials and message code were observed separately"
	if coherent {
		principalProof, processProof = ProofKernel, ProofKernel
		note = "the remote connection was obtained from this exact XPC dictionary and its process path matched the message-bound dynamic code"
	}
	path := C.GoString(observed.message_path)
	identifier := C.GoString(observed.signing_identifier)
	team := C.GoString(observed.team_identifier)
	peer := &Peer{Platform: "darwin", Transport: "xpc", ObservedAt: time.Now(), Notes: []string{note, "audit session and pidversion are unavailable through the public received-message API"}}
	peer.User = attr("user", User{Kind: "posix", UID: int(observed.connection_euid), GID: int(observed.connection_egid)}, principalProof, note)
	peer.Process = attr("process", Process{PID: int(observed.connection_pid)}, processProof, note)
	peer.Path = attr("path", path, ProofBound, "path of dynamic code selected from the exact XPC message")
	// ID-M6 (outside review 2.11): code another process of this user can
	// inject into proves the user and process only.
	if observed.program_code == 0 {
		peer.Path = unknown[string]("path", "the message's code proves no program (ID-M6): "+C.GoString(observed.program_refusal)+"; observed path "+path)
	} else {
		peer.cdhash = C.GoString(observed.cdhash)
	}
	peer.Package = unknown[string]("package", "message code validity does not establish a trusted publisher; observed signing identifier "+identifier)
	peer.Code = unknown[Code]("code", "message-bound code passed structural validity, but no trusted publisher requirement was applied; team "+team+" status "+C.GoString(observed.signing_status))
	// A team and identifier the requirement can quote are checked against
	// Apple's anchor on this exact message's code (ID-G2). Only a code that
	// satisfies it names its publisher.
	if requirement, ok := PublisherRequirement(team, identifier); ok {
		text := C.CString(requirement)
		var status C.int32_t
		checked := C.oa_xpc_request_check_requirement(native, text, &status)
		C.free(unsafe.Pointer(text))
		runtime.KeepAlive(request)
		if checked == C.OA_XPC_OK && status == 0 {
			peer.Code = attr("code", Code{Subject: "team " + team, TeamID: team, Product: identifier, TeamAnchored: true, Trusted: true, Status: "valid"}, ProofBound,
				"the exact message's code satisfies "+requirement)
		}
	}
	// A program a listed development key signed names that key's
	// publisher: the exact message's code meets the requirement naming the
	// key's certificate.
	if !peer.Code.Known() {
		keys, _ := DevTrustKeys()
		for _, key := range keys {
			requirement, ok := DevKeyRequirement(key, identifier, time.Now())
			if !ok {
				continue
			}
			text := C.CString(requirement)
			var status C.int32_t
			checked := C.oa_xpc_request_check_requirement(native, text, &status)
			C.free(unsafe.Pointer(text))
			runtime.KeepAlive(request)
			if checked == C.OA_XPC_OK && status == 0 {
				name := DevPublisherSubjectPrefix + key.Publisher
				peer.Code = attr("code", Code{Subject: name, Issuer: name, CommonName: name, Product: identifier, DevKeyID: key.KeyID, DevPublisher: key.Publisher, Trusted: true, Status: "valid"}, ProofBound,
					"the exact message's code satisfies "+requirement)
				break
			}
		}
	}
	return &Binding{peer: peer, boundAt: time.Now(), inner: &bindingState{inner: &xpcBinder{request: request}}}, nil
}

func xpcDeadline(ctx context.Context) C.uint64_t {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return C.uint64_t(C.oa_xpc_now_ns())
	}
	return C.uint64_t(uint64(C.oa_xpc_now_ns()) + uint64(remaining))
}
func xpcCancellation(ctx context.Context) (*C.oa_xpc_cancel, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var token *C.oa_xpc_cancel
	if err := xpcError(C.oa_xpc_cancel_create(&token)); err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { C.oa_xpc_cancel_fire(token); close(done) })
	release := func() {
		if !stop() {
			<-done
		}
		C.oa_xpc_cancel_free(token)
	}
	return token, release, nil
}
func OpenXPCClient(ctx context.Context, service, expectedProgram string, expectedEUID uint32, maxReply uint32) (*XPCClient, error) {
	if service == "" || expectedProgram == "" || strings.IndexByte(service, 0) >= 0 || strings.IndexByte(expectedProgram, 0) >= 0 {
		return nil, errors.New("identity: invalid XPC client arguments")
	}
	name := C.CString(service)
	program := C.CString(expectedProgram)
	defer C.free(unsafe.Pointer(name))
	defer C.free(unsafe.Pointer(program))
	token, release, err := xpcCancellation(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	var native *C.oa_xpc_client
	var why [xpcWhyLength]C.char
	if err := xpcServerError(C.oa_xpc_client_open(name, program, C.uint32_t(expectedEUID), C.size_t(maxReply), xpcDeadline(ctx), token, &native, &why[0], xpcWhyLength), &why); err != nil {
		return nil, err
	}
	client := &XPCClient{native: native}
	runtime.SetFinalizer(client, (*XPCClient).Close)
	return client, nil
}
func (c *XPCClient) acquire() (*C.oa_xpc_client, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.native == nil {
		return nil, false
	}
	c.calls.Add(1)
	return c.native, true
}
func (c *XPCClient) Call(ctx context.Context, frame []byte, oneWay bool) ([]byte, int, error) {
	if c == nil {
		return nil, 0, net.ErrClosed
	}
	native, ok := c.acquire()
	if !ok {
		return nil, 0, net.ErrClosed
	}
	defer c.calls.Done()
	token, release, cancelErr := xpcCancellation(ctx)
	if cancelErr != nil {
		return nil, 0, cancelErr
	}
	defer release()
	var input unsafe.Pointer
	if len(frame) > 0 {
		input = unsafe.Pointer(&frame[0])
	}
	var sent C.size_t
	var output unsafe.Pointer
	var length C.size_t
	var proofAttribute, proofRequired C.uint8_t
	one := C.uint8_t(0)
	if oneWay {
		one = 1
	}
	status := C.oa_xpc_client_call(native, input, C.size_t(len(frame)), one, xpcDeadline(ctx), token, &sent, &output, &length, &proofAttribute, &proofRequired)
	if output != nil {
		defer C.oa_xpc_bytes_free(output)
	}
	if status == C.OA_XPC_CALLER_PROOF_UNMET {
		return nil, int(sent), &XPCProofRefusal{Attribute: uint8(proofAttribute), Required: Proof(proofRequired)}
	}
	if err := xpcError(status); err != nil {
		return nil, int(sent), err
	}
	if uint64(length) > uint64(^uint32(0)>>1) {
		return nil, int(sent), errors.New("identity: XPC reply exceeds Go copy limit")
	}
	// The native call refused a reply from any pid but the confirmed one. A
	// fresh read after the reply shows that pid still held by the confirmed
	// instance, which then sent it (ID-M8).
	c.mu.Lock()
	instance := c.instance
	c.mu.Unlock()
	if instance != nil {
		if err := SameProcessInstance(Process{PID: instance.PID}, *instance); err != nil {
			return nil, int(sent), fmt.Errorf("%w: XPC reply after the confirmed server instance ended: %w", ErrNotProven, err)
		}
	}
	reply := C.GoBytes(output, C.int(length))
	runtime.KeepAlive(c)
	return reply, int(sent), nil
}

// ConfirmServerInstance proves that the server this client bootstrapped
// against is the process instance expected names [ID-M8]. It takes the pid
// of the bootstrap reply's coherent sender connection (ID-M3) and applies
// SameProcessInstance, whose fresh read shows that pid still carrying
// expected's pidversion. expected must have been read before this client was
// opened. Call it before the first frame; a mismatch closes the client.
// After it succeeds, Call refuses a reply from any other process instance.
func (c *XPCClient) ConfirmServerInstance(expected Process) error {
	if c == nil {
		return net.ErrClosed
	}
	native, ok := c.acquire()
	if !ok {
		return net.ErrClosed
	}
	pid := int(C.oa_xpc_client_server_pid(native))
	if err := SameProcessInstance(Process{PID: pid}, expected); err != nil {
		c.calls.Done()
		c.Close()
		return err
	}
	confirmed := expected
	c.mu.Lock()
	c.instance = &confirmed
	c.mu.Unlock()
	C.oa_xpc_client_pin_server(native)
	c.calls.Done()
	return nil
}

func (c *XPCClient) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		c.calls.Wait()
		return nil
	}
	c.closing = true
	native := c.native
	if native != nil {
		C.oa_xpc_client_close(native)
	}
	c.mu.Unlock()
	c.calls.Wait()
	c.mu.Lock()
	if c.native != nil {
		C.oa_xpc_client_free(c.native)
		c.native = nil
	}
	c.mu.Unlock()
	runtime.SetFinalizer(c, nil)
	return nil
}

// SelfCDHash is the code directory hash, in lower-case hex, of the code
// this process runs, when its own running code passes the code signature check. The error names
// the condition that failed.
func SelfCDHash() (string, error) {
	var out [129]C.char
	var why [160]C.char
	if C.oa_xpc_self_cdhash(&out[0], C.size_t(len(out)), &why[0], C.size_t(len(why))) == 0 {
		return "", fmt.Errorf("%w: %s", ErrNotProven, C.GoString(&why[0]))
	}
	return C.GoString(&out[0]), nil
}
