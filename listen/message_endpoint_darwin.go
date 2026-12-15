//go:build darwin && cgo

package listen

import (
	"context"
	"errors"
	"fmt"
	identity "github.com/openabstractions/abstraction-identity"
	"io"
	"strings"
)

type xpcListener struct{ native *identity.XPCListener }
type xpcConn struct{ request *identity.XPCRequest }

func listenMessageEndpoint(endpoint string) (Listener, bool, error) {
	if runtimeService, id, ok, err := handoffParts(endpoint); ok || err != nil {
		if err != nil {
			return nil, true, err
		}
		// The runtime that started this provider is serving its Mach service;
		// its reply bounds the handoff.
		native, err := identity.OpenXPCHandoffListener(context.Background(), runtimeService, id, DefaultMaxFrame)
		if err != nil {
			return nil, true, err
		}
		return &xpcListener{native}, true, nil
	}
	service, err := xpcService(endpoint)
	if err != nil {
		return nil, strings.HasPrefix(endpoint, "xpc:"), err
	}
	if service == "" {
		return nil, strings.HasPrefix(endpoint, "xpc:"), nil
	}
	native, err := identity.OpenXPCListener(service, DefaultMaxFrame)
	if err != nil {
		return nil, true, err
	}
	return &xpcListener{native}, true, nil
}

// ExpectHandoff lets this runtime take the handoff under endpoint's id from
// program, once HandoffStarted names the child. Call it before the start.
func ExpectHandoff(endpoint, program string) error {
	_, id, ok, err := handoffParts(endpoint)
	if err != nil || !ok {
		return errors.Join(err, errors.New("listen: not an XPC handoff endpoint"))
	}
	return identity.ExpectXPCHandoff(id, program)
}

// HandoffStarted names the child this runtime started on endpoint.
func HandoffStarted(endpoint string, pid int) error {
	_, id, ok, err := handoffParts(endpoint)
	if err != nil || !ok {
		return errors.Join(err, errors.New("listen: not an XPC handoff endpoint"))
	}
	return identity.StartedXPCHandoff(id, identity.Process{PID: pid})
}

// ForgetHandoff drops endpoint's handoff when its child has exited.
func ForgetHandoff(endpoint string) {
	unrouteHandoff(endpoint)
	if _, id, ok, _ := handoffParts(endpoint); ok {
		identity.ForgetXPCHandoff(id)
	}
}

func (l *xpcListener) Accept() (Conn, error) {
	request, err := l.native.Accept()
	if err != nil {
		return nil, err
	}
	return &xpcConn{request}, nil
}
func (l *xpcListener) Close() error { return l.native.Close() }
func (l *xpcListener) answerCapabilities(capabilities uint32, parts bool) {
	l.native.AnswerCapabilities(capabilities, parts)
}

// xpcParts reads a request in parts from its XPC session, each read under
// the stalled-I/O clock.
type xpcParts struct{ request *identity.XPCRequest }

func (p xpcParts) Read(b []byte) (int, error)       { return p.request.ReadPart(b, IOIdle()) }
func (c *xpcConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *xpcConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c *xpcConn) Bind() (*identity.Binding, error) { return nil, identity.ErrNoBinding }
func (c *xpcConn) Close() error                     { return c.request.Close() }
func (c *xpcConn) refuseProof(err error) error {
	tokens := proofRefusalBytes(err)
	return c.request.RefuseUnmetProof(tokens[4], identity.Proof(tokens[5]))
}
func (c *xpcConn) receiveMessage(ctx context.Context, limit uint32) (receivedMessage, error) {
	frame := c.request.Frame()
	if uint64(len(frame)) > uint64(limit) {
		return receivedMessage{}, ErrFrameTooLarge
	}
	var parts io.Reader
	if c.request.Continued() {
		parts = xpcParts{c.request}
	}
	binding, err := identity.BindXPCRequest(c.request)
	if err != nil {
		return receivedMessage{}, err
	}
	return receivedMessage{frame: frame, parts: parts, refuseParts: c.request.RefuseTooLarge, binding: binding, done: c.request.Done(), matchStarted: func(started *identity.Binding, evidence *identity.SealedResourceEvidence) (identity.Code, identity.Proof, error) {
		return evidence.MatchStartedXPCRequest(started, c.request)
	}, reply: func(replyCtx context.Context, reply []byte) error {
		if err := replyCtx.Err(); err != nil {
			return err
		}
		return c.request.Reply(reply)
	}}, nil
}
func (c FrameClient) messageFrameCall(ctx context.Context, frame []byte, oneWay bool) ([]byte, bool, error) {
	if c.Dialer != nil {
		return nil, false, nil
	}
	_, handoffID, handoff, err := handoffParts(currentHandoff(c.Endpoint))
	if err != nil {
		return nil, true, err
	}
	service, err := xpcService(c.Endpoint)
	if err != nil {
		return nil, strings.HasPrefix(c.Endpoint, "xpc:"), err
	}
	if service == "" && !handoff {
		return nil, strings.HasPrefix(c.Endpoint, "xpc:"), nil
	}
	inParts := uint64(len(frame)) > uint64(c.requestLimit())
	if c.Server == nil {
		return nil, true, ErrServerUntrusted
	}
	if err = c.Server.validate(); err != nil {
		return nil, true, err
	}
	if c.Server.Principal.Kind != "posix" || c.Server.Principal.UID < 0 || uint64(c.Server.Principal.UID) > uint64(^uint32(0)) {
		return nil, true, ErrServerUntrusted
	}
	var client *identity.XPCClient
	if handoff {
		client, err = identity.OpenXPCHandoffClient(ctx, handoffID, c.Server.Program, uint32(c.Server.Principal.UID), frameLimit(c.MaxFrame))
	} else {
		client, err = identity.OpenXPCClient(ctx, service, c.Server.Program, uint32(c.Server.Principal.UID), frameLimit(c.MaxFrame))
	}
	if err != nil {
		if errors.Is(err, identity.ErrNoBinding) {
			return nil, true, fmt.Errorf("%w: %w", ErrServerUntrusted, err)
		}
		return nil, true, err
	}
	defer client.Close()
	// The expectation was read before this dial. The bootstrap reply's
	// coherent pid and a fresh read prove the instance before any frame [ID-M8].
	if c.Server.Process != nil {
		if err := client.ConfirmServerInstance(*c.Server.Process); err != nil {
			return nil, true, fmt.Errorf("%w: server process instance mismatch: %w", ErrServerUntrusted, err)
		}
	}
	var reply []byte
	switch {
	case !inParts:
		reply, _, err = client.Call(ctx, frame, oneWay)
	case client.Capabilities()&CapabilityContinued == 0:
		// A receiver without the bit receives nothing of the request.
		return nil, true, errRequestTooLarge
	default:
		reply, _, err = client.CallParts(ctx, frame, c.partSize(), oneWay)
		if errors.Is(err, identity.ErrXPCTooLarge) {
			return nil, true, &requestRefusal{ErrFrameTooLarge}
		}
	}
	var refusal *identity.XPCProofRefusal
	if errors.As(err, &refusal) {
		if int(refusal.Attribute) < len(proofAttributes) {
			return nil, true, &ProofRefusal{Attribute: proofAttributes[refusal.Attribute], Required: refusal.Required}
		}
	}
	return reply, true, err
}
