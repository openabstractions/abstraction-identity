package identity

import "os"

// VerifyHeldFileCachedRevocation is VerifyHeldFile with revocation read from
// the machine's cache only, so it never waits on the network. A cached
// revocation answers the revoked verdict. With no cached answer it verifies
// again without revocation, returns that verdict and reports
// revocationUnknown true.
func VerifyHeldFileCachedRevocation(f *os.File) (code Code, proof Proof, revocationUnknown bool, err error) {
	code, proof, _, revocationUnknown, err = cachedRevocation(func(opts *Options) (Code, Proof, SignerKeys, error) {
		code, proof, err := VerifyHeldFile(f, opts)
		return code, proof, SignerKeys{}, err
	})
	return code, proof, revocationUnknown, err
}

// VerifyHeldFileSignerCachedRevocation is VerifyHeldFileCachedRevocation
// that also gives the accepted signer's keys from the verdict it returns.
func VerifyHeldFileSignerCachedRevocation(f *os.File) (code Code, proof Proof, keys SignerKeys, revocationUnknown bool, err error) {
	return cachedRevocation(func(opts *Options) (Code, Proof, SignerKeys, error) { return VerifyHeldFileSigner(f, opts) })
}

// cachedRevocation verifies once with revocation read from the cache and,
// when the cache holds no answer, once more without revocation.
func cachedRevocation(verify func(*Options) (Code, Proof, SignerKeys, error)) (Code, Proof, SignerKeys, bool, error) {
	code, proof, keys, err := verify(&Options{CheckRevocation: true})
	if err != nil || code.Status != StatusRevocationUnknown {
		return code, proof, keys, false, err
	}
	code, proof, keys, err = verify(nil)
	return code, proof, keys, err == nil, err
}
