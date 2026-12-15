package fileid

import (
	"io"
	"os"
	"testing"

	"github.com/openabstractions/abstraction-identity/testisolation/personfolders"
)

// TestMain runs this package's tests with the person's per-user folders
// inside a temporary folder (personfolders.Main); the junction, case and WOF
// fixtures start cmd, fsutil and compact, which inherit them.
//
// With holdImageVariable set, the binary is a running program whose image
// stays mapped until its parent stops it or closes its standard input
// (programkey_swap_windows_test.go).
func TestMain(m *testing.M) {
	if os.Getenv(holdImageVariable) == "1" {
		//unchecked: any end of standard input, the parent's close or its exit, ends the wait
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	os.Exit(personfolders.Main(m))
}

// holdImageVariable starts the test binary as a program that only waits.
const holdImageVariable = "OA_FILEID_HOLD_IMAGE"
