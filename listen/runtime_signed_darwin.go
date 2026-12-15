package listen

import identity "github.com/openabstractions/abstraction-identity"

// unsignedRuntimeConnects: a macOS runtime without a signature, or with an
// ad hoc one, connects and is logged, as a development build runs fully.
const unsignedRuntimeConnects = true

// peerCodeSignsRuntime: the binding verifies the running server's code.
const peerCodeSignsRuntime = true

// verifyRuntimeImage reads the code signature the Security framework
// verified for the running server, which the binding captured.
func verifyRuntimeImage(_ string, peer runtimePeer) (identity.Code, identity.Proof, identity.RuntimeImageRule, error) {
	code, proof := appleRuntimeImage(peer.code.Get())
	return code, proof, identity.RuntimeImageRule{}, nil
}
