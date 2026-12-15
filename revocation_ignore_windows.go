package identity

import (
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VerifyHeldFileSignerIgnoringRevocation is VerifyHeldFileSigner without
// revocation, also where the machine's policy makes Windows check
// revocation on every verification: a chain whose only fault is a
// revocation status that could not be read is accepted, and the signer it
// names is returned. A revoked or otherwise faulty chain is refused as
// VerifyHeldFileSigner refuses it.
func VerifyHeldFileSignerIgnoringRevocation(f *os.File) (Code, Proof, SignerKeys, error) {
	return VerifyHeldFileSigner(f, &Options{ignoreRevocation: true})
}

// revocationReadFault reports a WinVerifyTrust refusal that says only that
// revocation could not be read.
func revocationReadFault(err error) bool {
	var code uintptr
	if e, ok := err.(syscall.Errno); ok {
		code = uintptr(e)
	}
	switch code {
	case cryptERevocationOffline, cryptENoRevocationCheck, certERevocationFailure:
		return true
	}
	return false
}

// revocationReadOnly reports a chain error status whose only faults are an
// unread revocation status.
func revocationReadOnly(status uint32) bool {
	return status&^(windows.CERT_TRUST_REVOCATION_STATUS_UNKNOWN|windows.CERT_TRUST_IS_OFFLINE_REVOCATION) == 0
}

// trustProviderSignerChain is the prefix of CRYPT_PROVIDER_SGNR up to its
// chain context, with native alignment.
type trustProviderSignerChain struct {
	size         uint32
	verifyAsOf   windows.Filetime
	chainCount   uint32
	chain        uintptr
	signerType   uint32
	signer       uintptr
	err          uint32
	counterCount uint32
	counters     uintptr
	chainContext uintptr
}

// signerChainFaultsOnlyRevocation reports whether the primary signer of the
// open trust state has a chain whose only faults are an unread revocation
// status. Any read that fails answers false.
func signerChainFaultsOnlyRevocation(state windows.Handle) bool {
	if state == 0 || procWTHelperProvDataFromStateData.Find() != nil || procWTHelperGetProvSignerFromChain.Find() != nil {
		return false
	}
	provider, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(state))
	if provider == 0 {
		return false
	}
	signer, _, _ := procWTHelperGetProvSignerFromChain.Call(provider, 0, 0, 0)
	if signer == 0 {
		return false
	}
	var prefix trustProviderSignerChain
	var copied uintptr
	size := unsafe.Sizeof(prefix)
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), signer, (*byte)(unsafe.Pointer(&prefix)), size, &copied); err != nil || copied != size ||
		prefix.size < uint32(size) || prefix.chainContext == 0 {
		return false
	}
	var chain windows.CertChainContext
	size = unsafe.Sizeof(chain)
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), prefix.chainContext, (*byte)(unsafe.Pointer(&chain)), size, &copied); err != nil || copied != size ||
		chain.Size < uint32(unsafe.Sizeof(chain.Size)+unsafe.Sizeof(chain.TrustStatus)) {
		return false
	}
	return revocationReadOnly(chain.TrustStatus.ErrorStatus)
}
