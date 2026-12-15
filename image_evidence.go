package identity

// ImageEvidence is what identity observed of one program image: its path,
// its file identity, its code identity and proof, the
// SHA-256 digest and size of its bytes, and the platform the answer came
// from. Rights decides the image's standing from it.
type ImageEvidence struct {
	Program  string
	FileKey  string
	Code     Code
	Proof    Proof
	SHA256   string
	Size     int64
	Platform string
}
