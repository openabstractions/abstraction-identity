//go:build linux

package identity

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
)

// procAddr reads both the /proc/net/tcp and the /proc/net/tcp6 spelling of
// a loopback end, each address word in host order.
func TestProcAddrReadsBothLoopbackFamilies(t *testing.T) {
	word := func(b [4]byte) string { return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b[:])) }
	for spelled, want := range map[string]netip.AddrPort{
		word([4]byte{127, 0, 0, 1}) + ":1F90":                            netip.MustParseAddrPort("127.0.0.1:8080"),
		"000000000000000000000000" + word([4]byte{0, 0, 0, 1}) + ":1F90": netip.MustParseAddrPort("[::1]:8080"),
	} {
		got, ok := procAddr(spelled)
		if !ok || got != want {
			t.Fatalf("procAddr(%q) = %v %v, want %v", spelled, got, ok, want)
		}
	}
	for _, bad := range []string{"0100007F", "0100007F:", "0100007:1F90", "0000000000000000000000000100000:1F90", "zz00007F:1F90"} {
		if got, ok := procAddr(bad); ok {
			t.Fatalf("procAddr(%q) = %v, want refused", bad, got)
		}
	}
}
