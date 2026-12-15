package profile

import (
	"github.com/openabstractions/abstraction-identity/testisolation/personfolders"
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(personfolders.Main(m)) }
