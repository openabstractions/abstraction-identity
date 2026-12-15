//go:build !oa_identitytest

package identity

// identityTestImageRecordFailure fails no capture outside oa_identitytest
// builds.
func identityTestImageRecordFailure(string) bool { return false }
