//go:build !windows && !linux && !(darwin && cgo)

package identity

import "os"

func verifyHeldFileCaptured(_ *os.File, _ *Options, keys *SignerKeys) (Code, Proof, error) {
	if keys != nil {
		*keys = SignerKeys{}
	}
	return Code{}, ProofNone, ErrUnimplemented
}
