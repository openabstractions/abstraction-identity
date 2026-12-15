//go:build darwin && cgo

package identity

/*
#cgo CFLAGS: -std=c17 -fblocks
#include "xpc_native.h"
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"time"
	"unsafe"
)

// Requests in parts on XPC: each part is one
// message of the call's session, and the receiver asks for the next once its
// handler has read the last.

// ErrXPCTooLarge is the receiver's refusal of a request in parts as too large:
// it dispatched nothing.
var ErrXPCTooLarge = errors.New("identity: XPC receiver refused the request as too large")

// AnswerCapabilities has the listener answer capabilities, words of the
// session hello, in its bootstrap reply; parts says it takes requests in
// parts.
func (l *XPCListener) AnswerCapabilities(capabilities uint32, parts bool) {
	native, ok := l.acquire()
	if !ok {
		return
	}
	defer l.calls.Done()
	take := C.uint8_t(0)
	if parts {
		take = 1
	}
	C.oa_xpc_listener_answer_capabilities(native, C.uint64_t(capabilities), take)
	runtime.KeepAlive(l)
}

// Continued reports a request that arrives in parts; its Frame is empty and
// ReadPart reads it.
func (r *XPCRequest) Continued() bool {
	native, ok := r.acquire()
	if !ok {
		return false
	}
	defer r.calls.Done()
	return C.oa_xpc_request_continued(native) != 0
}

// ReadPart reads the next bytes of a request in parts. It returns io.EOF after
// the ending message's last byte, and a timeout when no part arrives within
// idle.
func (r *XPCRequest) ReadPart(p []byte, idle time.Duration) (int, error) {
	native, ok := r.acquire()
	if !ok {
		return 0, net.ErrClosed
	}
	defer r.calls.Done()
	var buffer unsafe.Pointer
	if len(p) > 0 {
		buffer = unsafe.Pointer(&p[0])
	}
	var read C.size_t
	var end C.uint8_t
	deadline := C.uint64_t(uint64(C.oa_xpc_now_ns()) + uint64(max(idle, 0)))
	status := C.oa_xpc_request_read(native, buffer, C.size_t(len(p)), deadline, &read, &end)
	runtime.KeepAlive(p)
	if err := xpcError(status); err != nil {
		if errors.Is(err, net.ErrClosed) {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	if end != 0 {
		return 0, io.EOF
	}
	return int(read), nil
}

// RefuseTooLarge refuses a request in parts unread: too large, never
// dispatched.
func (r *XPCRequest) RefuseTooLarge() error {
	native, ok := r.acquire()
	if !ok {
		return net.ErrClosed
	}
	defer r.calls.Done()
	err := xpcError(C.oa_xpc_request_refuse_too_large(native))
	runtime.KeepAlive(r)
	return err
}

// Capabilities are the words of the session hello the server's bootstrap
// reply answered; zero when it named none.
func (c *XPCClient) Capabilities() uint32 {
	native, ok := c.acquire()
	if !ok {
		return 0
	}
	defer c.calls.Done()
	return uint32(C.oa_xpc_client_capabilities(native))
}

// CallParts sends frame in parts of part bytes and returns the reply, as Call
// does. A refusal for its size returns ErrXPCTooLarge.
func (c *XPCClient) CallParts(ctx context.Context, frame []byte, part int, oneWay bool) ([]byte, int, error) {
	if c == nil {
		return nil, 0, net.ErrClosed
	}
	if part <= 0 || len(frame) <= part {
		return nil, 0, errors.New("identity: XPC parts need a request longer than one part")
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
	var sent C.size_t
	var output unsafe.Pointer
	var length C.size_t
	var proofAttribute, proofRequired C.uint8_t
	one := C.uint8_t(0)
	if oneWay {
		one = 1
	}
	status := C.oa_xpc_client_call_parts(native, unsafe.Pointer(&frame[0]), C.size_t(len(frame)), C.size_t(part), one,
		xpcDeadline(ctx), token, &sent, &output, &length, &proofAttribute, &proofRequired)
	runtime.KeepAlive(frame)
	if output != nil {
		defer C.oa_xpc_bytes_free(output)
	}
	switch status {
	case C.OA_XPC_CALLER_PROOF_UNMET:
		return nil, int(sent), &XPCProofRefusal{Attribute: uint8(proofAttribute), Required: Proof(proofRequired)}
	case C.OA_XPC_TOO_LARGE:
		return nil, int(sent), ErrXPCTooLarge
	}
	if err := xpcError(status); err != nil {
		return nil, int(sent), err
	}
	if uint64(length) > uint64(^uint32(0)>>1) {
		return nil, int(sent), errors.New("identity: XPC reply exceeds Go copy limit")
	}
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
