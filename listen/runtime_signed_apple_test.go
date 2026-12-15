package listen

import (
	"errors"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// A macOS runtime with no signature, an ad hoc signature or a signature
// check that could not be made reads as unsigned, which connects with a log
// line. A valid signature of another team keeps its verdict and is refused.
func TestAppleRuntimeImageUnsignedAndAdHoc(t *testing.T) {
	SetRuntimePublisher(func(ev identity.ImageEvidence) bool { return ev.Code.TeamID == "OWNTEAM" })
	t.Cleanup(func() { SetRuntimePublisher(nil) })
	admits := func(code identity.Code, proof identity.Proof) error {
		code, proof = appleRuntimeImage(code, proof)
		err := identity.RuntimeImageAdmits(code, proof, nil, identity.RuntimeImageRule{Own: ownRuntimeImage})
		return err
	}
	for name, c := range map[string]struct {
		code  identity.Code
		proof identity.Proof
	}{
		"unsigned":  {identity.Code{Status: "code object is not signed at all"}, identity.ProofUnsigned},
		"ad hoc":    {identity.Code{Trusted: true, Status: "valid"}, identity.ProofBound},
		"no answer": {identity.Code{}, identity.ProofNone},
	} {
		if err := admits(c.code, c.proof); err == nil || !isUnsigned(err) {
			t.Fatalf("%s did not read as unsigned: %v", name, err)
		}
	}
	other := identity.Code{Trusted: true, Status: "valid", TeamID: "OTHERTEAM", Subject: "team OTHERTEAM"}
	if err := admits(other, identity.ProofBound); err == nil || isUnsigned(err) {
		t.Fatalf("another team's runtime was not refused: %v", err)
	}
	own := identity.Code{Trusted: true, Status: "valid", TeamID: "OWNTEAM", Subject: "team OWNTEAM"}
	if err := admits(own, identity.ProofBound); err != nil {
		t.Fatalf("the runtime publisher's runtime was refused: %v", err)
	}
}

func isUnsigned(err error) bool { return errors.Is(err, identity.ErrRuntimeUnsigned) }
