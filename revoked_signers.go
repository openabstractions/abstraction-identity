package identity

import (
	"sync"
	"sync/atomic"
)

// statusRevokedSigner is Code.Status for a signature whose signer a
// background revocation check found revoked.
const statusRevokedSigner = "signed by a revoked certificate"

// revokedSigners are the signers RevokeSigner named in this process. A
// signature of one of them verifies as an invalid signature, so it names no
// publisher and no maker.
var revokedSigners struct {
	mu  sync.Mutex
	set map[SignerKeys]bool
	gen atomic.Uint64
}

// RevokeSigner records that the signer with keys is revoked: every later
// verification of a signature by it answers statusRevokedSigner with
// ProofInvalid, and cached process verdicts are decided afresh. Both keys
// must be set.
func RevokeSigner(keys SignerKeys) {
	if keys.Publisher == "" || keys.Issuer == "" {
		return
	}
	revokedSigners.mu.Lock()
	defer revokedSigners.mu.Unlock()
	if revokedSigners.set == nil {
		revokedSigners.set = map[SignerKeys]bool{}
	}
	if !revokedSigners.set[keys] {
		revokedSigners.set[keys] = true
		revokedSigners.gen.Add(1)
	}
}

func signerRevoked(keys SignerKeys) bool {
	if keys.Publisher == "" || keys.Issuer == "" {
		return false
	}
	revokedSigners.mu.Lock()
	defer revokedSigners.mu.Unlock()
	return revokedSigners.set[keys]
}

// revokedGeneration changes with each signer RevokeSigner adds.
func revokedGeneration() uint64 { return revokedSigners.gen.Load() }
