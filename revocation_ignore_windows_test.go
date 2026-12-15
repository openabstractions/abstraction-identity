package identity

import (
	"testing"

	"golang.org/x/sys/windows"
)

// A chain whose only fault is an unread revocation is accepted when
// revocation is ignored; a revoked chain or any other fault is not.
func TestRevocationReadOnlyAcceptsOnlyAnUnreadRevocation(t *testing.T) {
	for status, want := range map[uint32]bool{
		0: true,
		windows.CERT_TRUST_REVOCATION_STATUS_UNKNOWN:                                            true,
		windows.CERT_TRUST_REVOCATION_STATUS_UNKNOWN | windows.CERT_TRUST_IS_OFFLINE_REVOCATION: true,
		windows.CERT_TRUST_IS_REVOKED:                                                           false,
		windows.CERT_TRUST_IS_UNTRUSTED_ROOT | windows.CERT_TRUST_REVOCATION_STATUS_UNKNOWN:     false,
		windows.CERT_TRUST_IS_NOT_TIME_VALID:                                                    false,
	} {
		if got := revocationReadOnly(status); got != want {
			t.Errorf("chain status %#x: accepted %v, want %v", status, got, want)
		}
	}
}
