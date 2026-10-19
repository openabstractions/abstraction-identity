package listen

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// A provider's declared endpoint name can also name a service the runtime
// serves itself. Its runtime leaf's route takes only the calls that expect
// the provider's program, or no server; a call expecting another program's
// server keeps the platform dialer and its expectation.
func TestRouteKeepsCallsThatExpectAnotherServer(t *testing.T) {
	provider, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "runtime.exe")
	if err := os.WriteFile(other, []byte("runtime"), 0o600); err != nil {
		t.Fatal(err)
	}
	endpoint := Endpoint("oa-test-route-" + filepath.Base(t.TempDir()))
	var dialed atomic.Int32
	errLeaf := errors.New("dialed the leaf")
	unroute := Route(endpoint, provider, func(context.Context) (net.Conn, error) {
		dialed.Add(1)
		return nil, errLeaf
	})
	defer unroute()

	call := func(server *ServerExpectation) error {
		_, err := FrameClient{Endpoint: endpoint, Server: server, Timeout: time.Second}.ExchangeFrame([]byte("x"))
		return err
	}
	if err := call(&ServerExpectation{Program: other}); dialed.Load() != 0 {
		t.Fatalf("a call expecting another program's server reached the leaf: %v", err)
	}
	if err := call(&ServerExpectation{Program: provider}); dialed.Load() != 1 || !errors.Is(err, errLeaf) {
		t.Fatalf("a call expecting the provider's program did not reach the leaf: dialed %d, %v", dialed.Load(), err)
	}
	if err := call(nil); dialed.Load() != 2 || !errors.Is(err, errLeaf) {
		t.Fatalf("a call expecting no server did not reach the leaf: dialed %d, %v", dialed.Load(), err)
	}
	none := Route(endpoint+"-none", "", func(context.Context) (net.Conn, error) { return nil, errLeaf })
	defer none()
	if Routed(endpoint + "-none") {
		t.Fatal("a route without a program was installed")
	}
}
