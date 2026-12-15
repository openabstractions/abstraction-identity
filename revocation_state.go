package identity

// RevocationState is what an online revocation read learned of a signer.
type RevocationState uint8

const (
	// RevocationUnknown is a read that learned nothing: no answer, or one that could not be checked.
	RevocationUnknown RevocationState = iota
	// RevocationGood is a signer the revocation read found in good standing.
	RevocationGood
	// RevocationRevoked is a signer the revocation read found revoked.
	RevocationRevoked
)
