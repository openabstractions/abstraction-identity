package identity

import (
	"errors"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FetchHeldFileRevocation reads the revocation of the held file's embedded
// signer online, filling the machine's URL cache. It names the signer by the
// keys of the leaf the chain built to, read from this verification, whatever
// the answer: RevocationGood when Windows accepts the signature,
// RevocationRevoked when it reports the certificate revoked, and
// RevocationUnknown for every other answer. It waits on the network: a
// background check uses it, never a start or a prompt.
func FetchHeldFileRevocation(f *os.File) (SignerKeys, RevocationState, error) {
	path, ok := heldFilePath(f, "")
	if !ok {
		return SignerKeys{}, RevocationUnknown, errors.New("the held file could not be named")
	}
	pathW, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return SignerKeys{}, RevocationUnknown, err
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: pathW, File: windows.Handle(f.Fd())}
	signer, err := winTrustCall(windows.WTD_CHOICE_FILE, unsafe.Pointer(&fi), revokeFetch)
	keys := SignerKeys{Publisher: signer.publisherKey, Issuer: signer.issuerKey}
	if keys.Publisher == "" || keys.Issuer == "" {
		return SignerKeys{}, RevocationUnknown, nil
	}
	switch {
	case err == nil:
		return keys, RevocationGood, nil
	case errors.Is(err, syscall.Errno(certERevoked)):
		return keys, RevocationRevoked, nil
	}
	return keys, RevocationUnknown, nil
}
