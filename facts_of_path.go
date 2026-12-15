package identity

// FactsOfPath reads the facts of the program file at path: its code identity,
// verified through the open file, and its package. A file that does not open
// gives the facts of its path alone.
func FactsOfPath(path string) ProgramFacts {
	f, err := openSignatureFile(path)
	if err != nil {
		return FactsOfHeldFile(nil, path, Code{}, ProofNone)
	}
	defer f.Close()
	code, proof, _, err := VerifyHeldFilePublisher(f, nil)
	if err != nil {
		code, proof = Code{}, ProofNone
	}
	return FactsOfHeldFile(f, path, code, proof)
}
