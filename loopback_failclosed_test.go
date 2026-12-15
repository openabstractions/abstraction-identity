//go:build windows || linux

package identity

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// loopbackSides binds the accepted end with BindLoopback and the dialed end
// with BindLoopbackServer. In one process both name this process.
var loopbackSides = []struct {
	name string
	bind func(accepted, dialed net.Conn) (*Binding, error)
}{
	{"accepted", func(accepted, _ net.Conn) (*Binding, error) {
		return BindLoopback(accepted, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
	}},
	{"dialed", func(_, dialed net.Conn) (*Binding, error) {
		return BindLoopbackServer(dialed, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
	}},
}

// bindLoopbackPair binds one end of a fresh loopback connection on network.
func bindLoopbackPair(t *testing.T, network, address string, bind func(accepted, dialed net.Conn) (*Binding, error)) *Binding {
	t.Helper()
	// loopback-scan: judged every caller passes tcp4 127.0.0.1:0 or tcp6 [::1]:0
	l, err := net.Listen(network, address)
	if err != nil {
		if network == "tcp6" {
			t.Skipf("IPv6 loopback is unavailable on this machine: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	dialed, err := net.Dial(network, l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialed.Close() })
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accepted.Close() })
	b, err := bind(accepted, dialed)
	if err != nil {
		t.Fatalf("binding an honest loopback peer: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

// requireNamesThisProcess requires a recheck to pass and name this process.
func requireNamesThisProcess(t *testing.T, b *Binding, when string) {
	t.Helper()
	p, err := b.Peer()
	if err != nil {
		t.Fatalf("%s: an honest peer was refused: %v", when, err)
	}
	if process, _ := p.Process.Get(); process.PID != os.Getpid() {
		t.Fatalf("%s: bound pid %d; this process is pid %d", when, process.PID, os.Getpid())
	}
}

// requireUnproven requires every recheck path to refuse with ErrNoBinding and
// to name the read failure.
func requireUnproven(t *testing.T, b *Binding, cause error) {
	t.Helper()
	_, peerErr := b.Peer()
	checkErr := b.Check(Need{})
	retained, retainErr := b.RetainProcess()
	if retained != nil {
		retained.Close()
	}
	for name, err := range map[string]error{"Peer": peerErr, "Check": checkErr, "RetainProcess": retainErr} {
		if !errors.Is(err, ErrNoBinding) || errors.Is(err, ErrPeerMoved) || !strings.Contains(err.Error(), cause.Error()) {
			t.Errorf("%s with an unreadable owner table answered %v; want ErrNoBinding naming %q", name, err, cause)
		}
	}
}

// A recheck that cannot read the socket-owner table has not proved the peer,
// and refuses with ErrNoBinding over IPv4 loopback and over ::1, for both
// BindLoopback and BindLoopbackServer. Once the table reads again the same
// honest peer is named.
func TestLoopbackRecheckRefusesUnreadOwnerTable(t *testing.T) {
	for _, family := range []struct{ network, address string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		for _, side := range loopbackSides {
			t.Run(family.network+"/"+side.name, func(t *testing.T) {
				b := bindLoopbackPair(t, family.network, family.address, side.bind)
				requireNamesThisProcess(t, b, "before the failure")

				cause := errors.New("injected owner-table read failure")
				var reads int
				restore := failLoopbackOwnerTable(t, b, func(client netip.AddrPort) error {
					reads++
					if client.Addr().Is6() != (family.network == "tcp6") {
						t.Errorf("recheck read the owner table for %s on a %s connection", client, family.network)
					}
					return cause
				})
				requireUnproven(t, b, cause)
				if reads == 0 {
					t.Fatal("the recheck never read the owner table")
				}

				restore()
				requireNamesThisProcess(t, b, "after the table reads again")
			})
		}
	}
}
