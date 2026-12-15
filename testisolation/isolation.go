// Package testisolation keeps a Go test process off the OpenAbstractions
// installed on the computer. One _test.go file of every test package that
// can reach the runtime imports it blank:
//
//	import _ "github.com/openabstractions/abstraction-identity/testisolation"
//
// Its init gives an empty ABSTRACTION_RUNTIME_ENDPOINT an endpoint no
// runtime serves, which the programs a test starts inherit, and stops the
// test with one sentence when the variable names the installed runtime. A
// test that starts its own runtime names that runtime in the variable. The
// installed-product check and the Sandbox lanes set
// OA_TEST_ALLOW_INSTALLED_RUNTIME=1.
package testisolation

import (
	"fmt"
	"os"
	"sync/atomic"

	"github.com/openabstractions/abstraction-identity/testisolation/guard"
)

const (
	// Endpoint is the variable every runtime selection reads first.
	Endpoint = "ABSTRACTION_RUNTIME_ENDPOINT"
	// Allow leaves the variable as the caller set it.
	Allow = "OA_TEST_ALLOW_INSTALLED_RUNTIME"
	// AlsoInstalled names one more endpoint to treat as the installed one,
	// for the proof that no test reaches it.
	AlsoInstalled = guard.AlsoInstalled
	// Sentence is what a test that would reach the installed runtime says.
	Sentence = "This test would reach the OpenAbstractions installed on this computer. " +
		"Tests use an endpoint no runtime serves, or start their own runtime and name it in ABSTRACTION_RUNTIME_ENDPOINT."
)

// Installed reports whether endpoint is the installed runtime's endpoint.
func Installed(endpoint string) bool { return guard.Installed(endpoint) }

// Unserved is the endpoint no runtime serves, for this process tree. On
// Linux and macOS it lies in /nonexistent, a folder that does not exist and
// that an account other than root cannot create, so nothing can listen there.
func Unserved(windows bool, pid int) string {
	name := fmt.Sprintf("oa-test-unserved-%d-%d", pid, unservedSeq.Add(1))
	if windows {
		return `\\.\pipe\` + name
	}
	return "/nonexistent/" + name + ".sock"
}

// unservedSeq numbers the unserved endpoints of one process.
var unservedSeq atomic.Int64

// own is the unserved endpoint init gave this process, or "".
var own string

// OwnUnserved reports whether endpoint is the unserved endpoint this
// process gave itself at its start.
func OwnUnserved(endpoint string) bool { return own != "" && endpoint == own }

func init() {
	if os.Getenv(Allow) == "1" {
		return
	}
	current := os.Getenv(Endpoint)
	if current == "" {
		own = Unserved(os.PathSeparator == '\\', os.Getpid())
		_ = os.Setenv(Endpoint, own)
		return
	}
	if Installed(current) {
		fmt.Fprintf(os.Stderr, "%s (%s)\n", Sentence, current)
		os.Exit(2)
	}
}
