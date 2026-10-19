//go:build !darwin || !cgo

package listen

import (
	"context"
	"errors"
)

func listenMessageEndpoint(endpoint string) (Listener, bool, error) {
	if MessageEndpoint(endpoint) {
		return nil, true, errors.New("listen: XPC requires macOS with cgo")
	}
	return nil, false, nil
}
func (c FrameClient) messageFrameCall(context.Context, []byte, bool) ([]byte, bool, error) {
	if c.Dialer != nil {
		return nil, false, nil
	}
	if MessageEndpoint(c.Endpoint) {
		return nil, true, errors.New("listen: XPC requires macOS with cgo")
	}
	return nil, false, nil
}

// ExpectHandoff needs macOS with cgo; elsewhere a handoff endpoint is refused.
func ExpectHandoff(string, string) error { return errors.New("listen: XPC requires macOS with cgo") }

// HandoffStarted needs macOS with cgo.
func HandoffStarted(string, int) error { return errors.New("listen: XPC requires macOS with cgo") }

// ForgetHandoff has nothing to drop without macOS.
func ForgetHandoff(endpoint string) { unrouteHandoff(endpoint) }
