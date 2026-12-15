//go:build windows

package identity

// windowsVendorSigner is the signer subject of code Microsoft signed.
const windowsVendorSigner = "platform:Microsoft"

var platformTitleMarks = []TitleMark{{"Windows", windowsVendorSigner, true}, {"Microsoft", windowsVendorSigner, false}}

// platformSigner is windowsVendorSigner for code Microsoft signed: an
// embedded signature whose leaf names the organization Microsoft
// Corporation, or a system catalog signed as Microsoft Windows. A
// development key names no vendor.
func platformSigner(code Code) string {
	if !code.Trusted || code.DevPublisher != "" {
		return ""
	}
	if !code.Catalog && code.Organization == "Microsoft Corporation" || code.Catalog && code.Subject == "Microsoft Windows" {
		return windowsVendorSigner
	}
	return ""
}
