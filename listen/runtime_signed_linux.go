//go:build linux

package listen

import (
	"os"
	"strconv"

	identity "github.com/openabstractions/abstraction-identity"
)

// unsignedRuntimeConnects: published Linux runtimes carry no signature file,
// so a Linux runtime without one connects and is logged.
const unsignedRuntimeConnects = true

// peerCodeSignsRuntime: the binding's own code check is not the runtime check here.
const peerCodeSignsRuntime = false

// verifyRuntimeImage reads program's detached signature, program.p7s, over
// the image the proven process runs, read through /proc/<pid>/exe. A
// missing file reads as unsigned. A present file that is malformed, foreign
// or over other bytes reads as an invalid signature.
func verifyRuntimeImage(program string, peer runtimePeer) (identity.Code, identity.Proof, identity.RuntimeImageRule, error) {
	image := program
	if peer.pid > 0 {
		image = "/proc/" + strconv.Itoa(peer.pid) + "/exe"
	}
	f, err := os.Open(image)
	if err != nil {
		return identity.Code{}, identity.ProofNone, identity.RuntimeImageRule{}, err
	}
	defer f.Close()
	code, proof, _ := identity.DetachedCode(f, program)
	if proof == identity.ProofUnsigned && code.Status != identity.StatusNoSignature {
		proof = identity.ProofInvalid
	}
	return code, proof, identity.RuntimeImageRule{}, nil
}
