package identity

// TitleMark is a word in an app's title that belongs to one signer: Owner is
// that signer's subject as VerifiedPublisher returns it. A First mark counts
// only as the title's first word; another counts as any whole word.
type TitleMark struct {
	Word, Owner string
	First       bool
}

// TitleMarks are the platform vendor's marks on this platform, each with
// the vendor's signer as its owner.
func TitleMarks() []TitleMark { return append([]TitleMark(nil), platformTitleMarks...) }

// VerifiedPublisher is the signer of the file at program as a title rule
// reads it: the platform vendor's signer subject for code the vendor signed,
// else the program's publisher subject (PublisherSubject), else the empty
// string for a file that is unsigned, whose signature was not verified, or
// that runs code other publishers wrote (a script host or a program whose
// class runs foreign code), as PublisherSubject reads such a program.
func VerifiedPublisher(program string) string {
	code, proof, err := VerifyFile(program, nil)
	if err != nil || proof != ProofBound || !code.Trusted {
		return ""
	}
	return verifiedPublisherOf(program, code)
}

// verifiedPublisherOf is VerifiedPublisher for a program whose code was
// verified at ProofBound.
func verifiedPublisherOf(program string, code Code) string {
	if ScriptHostProgram(program, code) || ClassifyProgram(program, code).RunsForeignCode {
		return ""
	}
	if vendor := platformSigner(code); vendor != "" {
		return vendor
	}
	if address, ok := ProgramAddress(FactsOfHeldFile(nil, program, code, ProofBound)); ok && IsPublisherSubject(address) {
		return address
	}
	return ""
}
