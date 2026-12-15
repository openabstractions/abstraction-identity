//go:build darwin

package identity

import "strings"

// appleVendorSigner is the signer subject of code Apple signed.
const appleVendorSigner = "platform:Apple"

var platformTitleMarks = []TitleMark{{"Apple", appleVendorSigner, true}, {"macOS", appleVendorSigner, true}}

// platformSigner is appleVendorSigner for Apple's own code: a signature
// with no team, issued to Apple's software signing identity by an Apple
// authority. A development key names no vendor.
func platformSigner(code Code) string {
	if !code.Trusted || code.DevPublisher != "" || code.TeamID != "" {
		return ""
	}
	if code.Subject == "Software Signing" && strings.HasPrefix(code.Issuer, "Apple ") {
		return appleVendorSigner
	}
	return ""
}
