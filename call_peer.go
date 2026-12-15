package identity

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

// callPeerSource is the transport's received call: it proves its peer on
// request.
type callPeerSource interface {
	Peer() (*Peer, error)
}

type callPeerKey struct{}

// WithCallPeer returns ctx carrying call, the received call whose proven peer
// CallPeer reads. The receiving transport sets it when it dispatches a call.
// A nil call returns ctx unchanged.
func WithCallPeer(ctx context.Context, call interface{ Peer() (*Peer, error) }) context.Context {
	if call == nil {
		return ctx
	}
	return context.WithValue(ctx, callPeerKey{}, callPeerSource(call))
}

// CallPeer returns the proven peer of the call ctx was dispatched for, or nil
// when ctx carries no call or the call can no longer prove its peer.
func CallPeer(ctx context.Context) *Peer {
	if ctx == nil {
		return nil
	}
	call, _ := ctx.Value(callPeerKey{}).(callPeerSource)
	if call == nil {
		return nil
	}
	peer, err := call.Peer()
	if err != nil {
		return nil
	}
	return peer
}

// CallServiceMethod returns the service and method of the call ctx was
// dispatched for, or empty strings when ctx carries no call or the call names
// none.
func CallServiceMethod(ctx context.Context) (service, method string) {
	if ctx == nil {
		return "", ""
	}
	call, _ := ctx.Value(callPeerKey{}).(interface{ ServiceMethod() (string, string) })
	if call == nil {
		return "", ""
	}
	service, method = call.ServiceMethod()
	return callName(service), callName(method)
}

// WithoutCallPeer returns ctx carrying no call, so CallPeer and
// CallServiceMethod under it read nothing.
func WithoutCallPeer(ctx context.Context) context.Context {
	return context.WithValue(ctx, callPeerKey{}, callPeerSource(nil))
}

// maxCallName bounds a call name read from the caller's own request.
const maxCallName = 64

// callName is a name the caller wrote, cut to maxCallName bytes of valid
// UTF-8 with control characters replaced, for a log line.
func callName(name string) string {
	name = strings.ToValidUTF8(name, "\uFFFD")
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, name)
	for len(name) > maxCallName {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return name
}
