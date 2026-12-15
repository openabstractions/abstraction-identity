package identity

import "testing"

// The cached-revocation check answers a cached revocation at once; with no
// cached answer, offline or unknown, the signature's own verdict decides
// and the revocation is reported unknown.
func TestCachedRevocationFallsBackToTheSignature(t *testing.T) {
	signer := SignerKeys{Publisher: "publisher"}
	revoked := Code{Status: "signed by a revoked certificate"}
	for name, c := range map[string]struct {
		cached, plain Code
		calls         int
		want          Code
		unknown       bool
	}{
		"offline": {Code{Status: StatusRevocationUnknown}, Code{Trusted: true}, 2, Code{Trusted: true}, true},
		"unknown": {Code{Status: StatusRevocationUnknown}, Code{Status: "untrusted"}, 2, Code{Status: "untrusted"}, true},
		"revoked": {revoked, Code{Trusted: true}, 1, revoked, false},
	} {
		t.Run(name, func(t *testing.T) {
			var calls []bool
			code, _, keys, unknown, err := cachedRevocation(func(opts *Options) (Code, Proof, SignerKeys, error) {
				calls = append(calls, opts != nil && opts.CheckRevocation)
				if opts != nil && opts.CheckRevocation {
					return c.cached, ProofInvalid, SignerKeys{}, nil
				}
				return c.plain, ProofBound, signer, nil
			})
			if err != nil || code != c.want || unknown != c.unknown || len(calls) != c.calls || !calls[0] {
				t.Fatalf("code %+v unknown %v calls %v err %v", code, unknown, calls, err)
			}
			if c.calls == 2 && (calls[1] || keys != signer) {
				t.Fatalf("the fallback checked revocation %v or lost the keys %+v", calls[1], keys)
			}
		})
	}
}
