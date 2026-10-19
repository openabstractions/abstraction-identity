//go:build linux

package identity

import (
	"errors"
	"net/netip"
	"testing"
)

func linuxLoopbackBinding(t *testing.T, b *Binding) *loopbackLinuxBinding {
	t.Helper()
	inner, ok := b.inner.(*bindingState).inner.(*loopbackLinuxBinding)
	if !ok {
		t.Fatalf("binding holds %T, not a loopback binding", b.inner.(*bindingState).inner)
	}
	return inner
}

// failLoopbackOwnerTable makes b's rechecks read /proc/net/tcp and
// /proc/net/tcp6 as failing with fail's error, and returns the restore.
func failLoopbackOwnerTable(t *testing.T, b *Binding, fail func(client netip.AddrPort) error) (restore func()) {
	t.Helper()
	inner := linuxLoopbackBinding(t, b)
	inner.table = func(client, _ netip.AddrPort) (tcpRow, bool, error) {
		return tcpRow{}, false, fail(client)
	}
	return func() { inner.table = nil }
}

// The Linux owner lookup has two more reads behind the table: the descriptor
// scan that finds the holder, and the second table read that tells a teardown
// from a vanished holder. Either one failing refuses the recheck with
// ErrNoBinding, over IPv4 loopback and over ::1.
func TestLoopbackRecheckRefusesUnreadHolderScanAndRescan(t *testing.T) {
	for _, family := range []struct{ network, address string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		for _, side := range loopbackSides {
			t.Run(family.network+"/"+side.name, func(t *testing.T) {
				b := bindLoopbackPair(t, family.network, family.address, side.bind)
				inner := linuxLoopbackBinding(t, b)

				scanErr := errors.New("injected descriptor scan failure")
				inner.scan = func(uint64, int) ([]int, error) { return nil, scanErr }
				requireUnproven(t, b, scanErr)
				inner.scan = nil
				requireNamesThisProcess(t, b, "after the scan reads again")

				// The first table read sees the established row; the scan
				// finds no holder; the second table read fails.
				rescanErr := errors.New("injected second table read failure")
				var reads int
				inner.scan = func(uint64, int) ([]int, error) { return nil, nil }
				inner.table = func(client, server netip.AddrPort) (tcpRow, bool, error) {
					reads++
					if reads%2 == 0 {
						return tcpRow{}, false, rescanErr
					}
					return socketRow(client, server)
				}
				requireUnproven(t, b, rescanErr)
				inner.scan, inner.table = nil, nil
				requireNamesThisProcess(t, b, "after the rescan reads again")
			})
		}
	}
}
