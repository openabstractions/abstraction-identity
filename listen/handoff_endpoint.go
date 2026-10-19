package listen

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
)

// HandoffPrefix starts a provider's handoff endpoint on macOS (ruling
// 2026-12-06, ID-M7): xpc-handoff:<runtime Mach service>:<id>. It is a launch
// argument between a runtime and the child it starts. A provider listening on
// it opens an anonymous XPC listener and hands its endpoint to that runtime
// service under id (macOS ruling A4, "hands its endpoint to the runtime").
// The runtime calls the provider through the same string.
const HandoffPrefix = "xpc-handoff:"

// HandoffEndpoint is the handoff endpoint for id, exactly 32 lowercase hex
// characters, under the runtime's Mach service endpoint (xpc:<service>).
func HandoffEndpoint(runtimeEndpoint, id string) (string, error) {
	service, err := xpcService(runtimeEndpoint)
	if err != nil {
		return "", err
	}
	if service == "" || !validHandoffID(id) {
		return "", errors.New("listen: invalid XPC handoff endpoint")
	}
	return HandoffPrefix + service + ":" + id, nil
}

// DrawHandoff draws a fresh id for one launch of program under the same
// runtime service as stable, the endpoint the runtime's callers hold for that
// provider. On macOS the runtime then expects the launch's handoff
// (ExpectHandoff), and a call on stable reaches the launch until
// ForgetHandoff. The returned launch endpoint is the child's argument.
func DrawHandoff(stable, program string) (string, error) {
	service, _, ok, err := handoffParts(stable)
	if err != nil || !ok {
		return "", errors.Join(err, errors.New("listen: not an XPC handoff endpoint"))
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	launch, err := HandoffEndpoint("xpc:"+service, hex.EncodeToString(id[:]))
	if err != nil {
		return "", err
	}
	if err := ExpectHandoff(launch, program); err != nil {
		return "", err
	}
	handoffRoutes.Lock()
	handoffRoutes.launch[stable] = launch
	handoffRoutes.Unlock()
	return launch, nil
}

// handoffRoutes maps each stable handoff endpoint to its current launch.
var handoffRoutes = struct {
	sync.Mutex
	launch map[string]string
}{launch: map[string]string{}}

// currentHandoff is the launch endpoint a call on endpoint reaches.
func currentHandoff(endpoint string) string {
	handoffRoutes.Lock()
	defer handoffRoutes.Unlock()
	if launch, ok := handoffRoutes.launch[endpoint]; ok {
		return launch
	}
	return endpoint
}

// unrouteHandoff drops any route to launch.
func unrouteHandoff(launch string) {
	handoffRoutes.Lock()
	defer handoffRoutes.Unlock()
	for stable, current := range handoffRoutes.launch {
		if current == launch {
			delete(handoffRoutes.launch, stable)
		}
	}
}

// MessageEndpoint reports whether endpoint names a message transport (XPC)
// that a program passes through unchanged instead of resolving as a path.
func MessageEndpoint(endpoint string) bool {
	return strings.HasPrefix(endpoint, "xpc:") || strings.HasPrefix(endpoint, HandoffPrefix)
}

// handoffParts splits a handoff endpoint. ok is false for any other form.
func handoffParts(endpoint string) (service, id string, ok bool, err error) {
	rest, found := strings.CutPrefix(endpoint, HandoffPrefix)
	if !found {
		return "", "", false, nil
	}
	at := strings.LastIndexByte(rest, ':')
	if at < 0 {
		return "", "", true, errors.New("listen: invalid XPC handoff endpoint")
	}
	service, id = rest[:at], rest[at+1:]
	if checked, err := xpcService("xpc:" + service); err != nil || checked == "" || !validHandoffID(id) {
		return "", "", true, errors.New("listen: invalid XPC handoff endpoint")
	}
	return service, id, true, nil
}

func validHandoffID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'f' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
