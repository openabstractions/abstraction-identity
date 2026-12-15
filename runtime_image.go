package identity

import (
	"errors"
	"fmt"
)

// StatusUntrustedRoot is Code.Status for a signature whose digest and
// signature verified while its chain ends at a root this machine does not
// trust, as with a development key missing from the trust list.
const StatusUntrustedRoot = "signed by a certificate chaining to a root this machine does not trust"

// StatusNoSignature is Code.Status for an image that carries no signature:
// no embedded Authenticode signature on Windows, no detached signature file
// beside the program on Linux.
const StatusNoSignature = "no signature"

// ErrRuntimeUnsigned is RuntimeImageAdmits' answer for a runtime image that
// carries no signature and that RuntimeImageRule.Unsigned does not admit.
// Each caller decides what it means on its system: activation refuses the
// start, and a client may connect and log.
var ErrRuntimeUnsigned = errors.New("the runtime image carries no signature")

// RuntimeImageRule is what RuntimeImageAdmits needs beside the image's
// verified signature.
type RuntimeImageRule struct {
	// Own reports whether a verified signature is the runtime publisher's.
	Own func(ImageEvidence) bool
	// Unsigned admits an image with no signature, or names why not. Nil
	// admits none.
	Unsigned func() error
	// Untrusted admits an intact signature under a root this machine does
	// not trust, or names why not. Nil admits none.
	Untrusted func() error
}

// RuntimeImageAdmits decides whether a runtime image, verified as code and
// proof with the verification error err, stands as the runtime. A signed
// image stands only when rule.Own accepts it. An image with no signature
// stands when rule.Unsigned admits it; otherwise the answer wraps
// ErrRuntimeUnsigned. An intact signature under an untrusted root stands
// only through rule.Untrusted. A tampered, revoked, foreign-signed or
// unreadable image never stands.
func RuntimeImageAdmits(code Code, proof Proof, err error, rule RuntimeImageRule) error {
	switch {
	case err != nil:
		return fmt.Errorf("its signature could not be read: %w", err)
	case proof == ProofUnsigned:
		if rule.Unsigned == nil {
			return ErrRuntimeUnsigned
		}
		if reason := rule.Unsigned(); reason != nil {
			return fmt.Errorf("%w: %w", ErrRuntimeUnsigned, reason)
		}
		return nil
	case proof == ProofInvalid && code.Status == StatusUntrustedRoot:
		if rule.Untrusted == nil {
			return errors.New("its signature has an untrusted root")
		}
		if reason := rule.Untrusted(); reason != nil {
			return fmt.Errorf("its signature has an untrusted root, and %w", reason)
		}
		return errors.New("its signature has an untrusted root, and its certificate is not a valid code-signing certificate")
	case rule.Own != nil && rule.Own(ImageEvidence{Code: code, Proof: proof}):
		return nil
	case code.DevPublisher != "":
		return errors.New("its development key does not stand for the runtime's publisher")
	case proof != ProofBound || !code.Trusted || code.Catalog:
		return fmt.Errorf("its signature is not trusted: %s", code.Status)
	}
	return fmt.Errorf("it is signed by %q, not by the runtime's publisher", code.Subject)
}
