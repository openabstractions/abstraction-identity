package identity

import (
	"os"
	"testing"
)

// heldDigestOf opens path, holds its content and asks for its digest,
// counting each read in reads; read answers answer.
func heldDigestOf(t *testing.T, path string, reads *int, answer string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	held := HoldContent(f)
	defer held.Close()
	got, _, ok := held.Digest(func() (string, int64, bool) {
		*reads++
		return answer, int64(len(answer)), answer != ""
	})
	if !ok && answer != "" {
		t.Fatal("the digest read failed")
	}
	return got
}
