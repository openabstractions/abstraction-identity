//go:build windows

package identity

import (
	"net/netip"
	"testing"
)

// failLoopbackOwnerTable makes b's rechecks read GetExtendedTcpTable as
// failing with fail's error, and returns the restore.
func failLoopbackOwnerTable(t *testing.T, b *Binding, fail func(client netip.AddrPort) error) (restore func()) {
	t.Helper()
	inner, ok := b.inner.(*bindingState).inner.(*loopbackWindowsBinding)
	if !ok {
		t.Fatalf("binding holds %T, not a loopback binding", b.inner.(*bindingState).inner)
	}
	inner.table = func(client, _ netip.AddrPort) (tcpOwner, bool, error) {
		return tcpOwner{}, false, fail(client)
	}
	return func() { inner.table = nil }
}
