package identity

import "path/filepath"

// ErrLowIntegrity refuses a program right to a low-integrity Windows caller
// (lowIntegrity; architect ruling 40 and its addendum, 2026-11-24). Its word
// is low_integrity. errors.Is(err, ErrNotProven) holds for it too, so a site
// that refuses every unproven program keeps refusing it.
var ErrLowIntegrity error = lowIntegrityError{}

type lowIntegrityError struct{}

func (lowIntegrityError) Error() string {
	return "identity: low_integrity: the caller runs below medium integrity or in an AppContainer, and is neither an OA box the runtime recorded nor a packaged app in its own container, so only its user is proven"
}

func (lowIntegrityError) Is(target error) bool { return target == ErrNotProven }

// whyLowIntegrity is the reason a low-integrity peer's program attributes
// carry.
const whyLowIntegrity = "low_integrity: the process runs below medium integrity or in an AppContainer, and is neither an OA box the runtime recorded nor a packaged app in its own container; the OS sandboxed it, so it is proven to its user only and receives none of its program's rights"

// lowIntegrity is the bound peer fact behind ErrLowIntegrity (architect
// ruling 40 and its addendum, 2026-11-24): a Windows peer whose token's
// mandatory label is below medium, or could not be read, or whose token is
// in an AppContainer. Such a process is one the OS sandboxed, a browser
// renderer or a low-integrity copy of an ordinary program among them; giving
// it its image's identity would undo the sandbox. Two kinds of caller keep
// their identity (sandboxExempt): an OA box the runtime recorded, and a
// packaged app's own process in its package's container. The integrity level itself is
// recorded on the bound User (Integrity, IntegrityRID). A container is
// decisive whatever the recorded level. Every other peer reads false: macOS,
// Linux and synthetic peers outside a container have no equivalent.
func (p *Peer) lowIntegrity() bool {
	if p == nil || p.Platform != "windows" {
		return false
	}
	u, proof := p.User.Get()
	if proof == ProofNone || u.Kind != "windows" {
		return false
	}
	if !u.Container.In() && (u.Integrity == "" || u.Integrity != "unknown" && u.IntegrityRID >= mediumIntegrityRID) {
		return false
	}
	return !p.sandboxExempt(u)
}

// sandboxExempt reports the two sandboxed callers that keep their identity
// (ruling 40 addendum, point 2):
//   - an OA box by the runtime's box record: its container's profile name
//     proves the box (Container.Box, ID-O1), its process is a member of the
//     job object the box's launch created (Container.Box is reported only
//     then: bindBoxJob, ruling 40's second addendum), and this process
//     admitted that container for the box root's record (AdmitServerQueries,
//     which the runtime holds for every box recorded under its box root and
//     releases when the record goes);
//   - a packaged app's own process: its package full name read from its
//     token at ProofSigned names a valid package family, its token is in the
//     AppContainer Windows derives for that family, and its image lies in the
//     package's install folder, the check SubjectProgram makes before it
//     names the package.
//
// Any other AppContainer is proven to its user only: one a low-integrity
// process made for itself, a browser renderer's, and a packaged process that
// runs an image from outside its package or outside its package's own
// container among them.
func (p *Peer) sandboxExempt(u User) bool {
	if !u.Container.In() {
		return false
	}
	if u.Container.Box != "" && serverQueryAdmitted(u.Container.ID) {
		return true
	}
	full, err := p.Package.AtLeast(ProofSigned)
	if err != nil {
		return false
	}
	family, ok := PackageFamily(full)
	if !ok || !packageContainer(family, u.Container.ID) {
		return false
	}
	path, err := p.Path.AtLeast(ProofBound)
	if err != nil || !filepath.IsAbs(path) {
		return false
	}
	root, err := packageInstallPath(full)
	return err == nil && within(filepath.Clean(path), filepath.Clean(root))
}

// capLowIntegrity leaves a low-integrity peer user-level proof only: its path
// stays as a pid-rung record for logs, and its package and code are
// withdrawn, so no rule about its program, package or publisher reaches it.
// Every Windows peer constructor calls it last.
func (p *Peer) capLowIntegrity() {
	if !p.lowIntegrity() {
		return
	}
	if path, proof := p.Path.Get(); proof > ProofPID {
		p.Path = attr("path", path, ProofPID, whyLowIntegrity)
	}
	p.Package = unknown[string]("package", whyLowIntegrity)
	p.Code = unknown[Code]("code", whyLowIntegrity)
	p.note("%s", whyLowIntegrity)
}
