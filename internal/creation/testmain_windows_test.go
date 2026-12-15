package creation

import (
	"os"
	"testing"

	"github.com/openabstractions/abstraction-identity/testisolation/personfolders"
)

// The processes these tests start inherit a stand-in person's folders.
func TestMain(m *testing.M) { os.Exit(personfolders.Main(m)) }
