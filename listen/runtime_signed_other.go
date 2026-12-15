//go:build !windows && !linux && !darwin

package listen

import identity "github.com/openabstractions/abstraction-identity"

// unsignedRuntimeConnects: these systems have no runtime signature to read.
const unsignedRuntimeConnects = true

// peerCodeSignsRuntime: the binding's own code check is not the runtime check here.
const peerCodeSignsRuntime = false

func verifyRuntimeImage(string, runtimePeer) (identity.Code, identity.Proof, identity.RuntimeImageRule, error) {
	return identity.Code{Status: identity.StatusNoSignature}, identity.ProofUnsigned, identity.RuntimeImageRule{}, nil
}
