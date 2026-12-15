//go:build oa_identitytest && linux

package privatedir

import "testing"

// IdentityTestAccountDatabases makes PersonalGroup read group and passwd as
// the account databases for the rest of the test.
func IdentityTestAccountDatabases(t testing.TB, group, passwd string) {
	t.Helper()
	savedGroup, savedPasswd := groupDatabase, passwdDatabase
	groupDatabase, passwdDatabase = group, passwd
	t.Cleanup(func() { groupDatabase, passwdDatabase = savedGroup, savedPasswd })
}
