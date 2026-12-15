//go:build windows

package identity

import (
	"crypto/sha256"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The signer's names count only under a root the machine trusts.
// WinVerifyTrust's default chain engine also accepts a root in the account's
// own Root store, which any program of the account can add. After
// WinVerifyTrust accepts a file, the root of the chain it built is looked up by
// SHA-256 in the machine's Root and AuthRoot stores: the local machine's own,
// group policy's and the enterprise's. A root found only in the account's
// stores leaves the code valid with no names: no subject, issuer, publisher,
// maker or P-06 key. No second chain is built and nothing is fetched.

// machineRootStores are the machine's stores of trusted roots, by
// location and name.
var machineRootStores = []struct {
	location uint32
	name     string
}{
	{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, "Root"},
	{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, "AuthRoot"},
	{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY, "Root"},
	{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY, "AuthRoot"},
	{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE, "Root"},
	{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE, "AuthRoot"},
}

// machineRootHolds reports whether a machine root store holds a certificate
// whose encoding has the SHA-256 digest root. A store the machine does not
// have holds nothing; any other failure to open or read a store before the
// root is found answers false, which clears every name. Tests replace it.
var machineRootHolds = func(root [sha256.Size]byte) bool {
	for _, s := range machineRootStores {
		name, err := windows.UTF16PtrFromString(s.name)
		if err != nil {
			return false
		}
		store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
			s.location|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(name)))
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			continue
		}
		if err != nil {
			return false
		}
		found, read := storeHolds(store, root)
		windows.CertCloseStore(store, 0)
		if found {
			return true
		}
		if !read {
			return false
		}
	}
	return false
}

// storeHolds reports whether store holds a certificate whose encoding has
// the SHA-256 digest root, and whether the whole store was read.
func storeHolds(store windows.Handle, root [sha256.Size]byte) (found, read bool) {
	var cert *windows.CertContext
	for {
		next, err := windows.CertEnumCertificatesInStore(store, cert)
		if next == nil {
			// The end of the store is CRYPT_E_NOT_FOUND.
			return false, errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND))
		}
		cert = next
		if cert.Length > 0 && cert.Length <= 65536 &&
			sha256.Sum256(unsafe.Slice(cert.EncodedCert, cert.Length)) == root {
			windows.CertFreeCertificateContext(cert)
			return true, true
		}
	}
}

// trustProviderSigner is the fixed prefix of CRYPT_PROVIDER_SGNR this
// package reads: its size, the verification time and the number of
// certificates in the signer's chain.
type trustProviderSigner struct {
	size       uint32
	verifyAsOf windows.Filetime
	chainCount uint32
}

// acceptedChainRootDER copies the DER of the last certificate of the chain
// WinVerifyTrust built for the accepted signer (signer, a
// CRYPT_PROVIDER_SGNR): its root. nil when any read fails.
func acceptedChainRootDER(signer uintptr) []byte {
	if signer == 0 {
		return nil
	}
	var prefix trustProviderSigner
	var copied uintptr
	size := unsafe.Sizeof(prefix)
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), signer, (*byte)(unsafe.Pointer(&prefix)), size, &copied); err != nil || copied != size ||
		prefix.size < uint32(size) || prefix.chainCount == 0 || prefix.chainCount > 64 {
		return nil
	}
	root, _, _ := procWTHelperGetProvCertFromChain.Call(signer, uintptr(prefix.chainCount-1))
	if root == 0 {
		return nil
	}
	return acceptedCertificateDER(trustProviderCertificate(root, windows.ReadProcessMemory), windows.ReadProcessMemory)
}

// namesUnderMachineRoot keeps s's names when rootDER, the root of its
// chain, is in a machine root store, and clears them otherwise.
func namesUnderMachineRoot(s trustSigner, rootDER []byte) trustSigner {
	if len(rootDER) > 0 && machineRootHolds(sha256.Sum256(rootDER)) {
		return s
	}
	s.subject, s.issuer, s.publisherKey, s.issuerKey, s.name = "", "", "", "", leafSubject{}
	return s
}
