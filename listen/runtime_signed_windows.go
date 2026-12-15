package listen

import (
	"errors"
	"log/slog"
	"os"

	"golang.org/x/sys/windows"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// unsignedRuntimeConnects: on Windows an unsigned runtime connects only
// where activation would start it.
const unsignedRuntimeConnects = false

// peerCodeSignsRuntime: the binding's own code check is not the runtime check here.
const peerCodeSignsRuntime = false

// verifyHeldRuntime verifies a held runtime image with revocation read from
// the machine's cache only.
var verifyHeldRuntime = identity.VerifyHeldFileCachedRevocation

// runtimeMachineOwned reports nil when program and every folder above it
// are owned and changed only by the machine's owners.
var runtimeMachineOwned = func(program string) error {
	return trustedpath.CheckExecutable(program, trustedpath.MachineOwners())
}

// verifyRuntimeImage reads the Authenticode signature of program, held
// open for reading without write sharing, and refuses a file other than
// the image the proven process was captured running. The hold shares
// deletion, so Setup can rename or delete the image during the check; the
// check judges the held file, whose identity was compared first.
// Revocation is read from the machine's cache. An unsigned image stands
// where no user can change it, and an intact image under an untrusted root
// stands through identity's developer-machine rule, as activation judges
// them.
func verifyRuntimeImage(program string, peer runtimePeer) (identity.Code, identity.Proof, identity.RuntimeImageRule, error) {
	name, err := windows.UTF16PtrFromString(program)
	if err != nil {
		return identity.Code{}, identity.ProofNone, identity.RuntimeImageRule{}, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return identity.Code{}, identity.ProofNone, identity.RuntimeImageRule{}, &os.PathError{Op: "open", Path: program, Err: err}
	}
	f := os.NewFile(uintptr(h), program)
	defer f.Close()
	if err := sameRuntimeImage(f, peer); err != nil {
		return identity.Code{}, identity.ProofNone, identity.RuntimeImageRule{}, err
	}
	code, proof, revocationUnknown, err := verifyHeldRuntime(f)
	if err == nil && revocationUnknown {
		slog.Info("listen: runtime revocation not cached; its signature decides", "program", program)
	}
	rule := identity.RuntimeImageRule{
		Unsigned: func() error { return runtimeMachineOwned(program) },
	}
	if proof == identity.ProofInvalid && code.Status == identity.StatusUntrustedRoot {
		dev := identity.DeveloperMachine(h)
		rule.Untrusted = func() error { return dev }
	}
	return code, proof, rule, err
}

// errOtherRuntimeImage reports a file at the program's path other than the
// image the proven process runs.
var errOtherRuntimeImage = errors.New("the file at the program's path is not the image the server runs")

// sameRuntimeImage compares the held file's identity with the image file
// the binding recorded for the server process.
func sameRuntimeImage(f *os.File, peer runtimePeer) error {
	if !peer.keyKnown {
		return errors.New("the server's image file identity is not recorded")
	}
	key, err := identity.FileKeyOf(f)
	if err != nil {
		return err
	}
	if key != peer.imageKey {
		return errOtherRuntimeImage
	}
	return nil
}
