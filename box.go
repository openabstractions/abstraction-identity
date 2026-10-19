package identity

import (
	"errors"
	"path/filepath"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// Container is the operating-system container a User runs in (ID-O1): the
// native form of the identity.thrift Container record, carried as
// User.Container. The zero value means the user runs in no container this
// package recognizes.
type Container struct {
	// Kind names the mechanism: "appcontainer" on Windows.
	Kind string
	// ID is the container's own identifier: the AppContainer SID on Windows.
	ID string
	// Box is the OA box the container is, "<app>/<workspace>", and empty for
	// any other container. It is set only when the container's name proves it
	// (BoxOfProfile): on Windows the profile name whose derived SID is ID.
	Box string
}

// In reports whether the user runs in a container.
func (c Container) In() bool { return c.Kind != "" }

// BoxSubjectPrefix starts the subject program of a process inside an OA box
// (ID-O1): "box:<app>/<workspace>" for one box, and "box:<app>" for the rule
// that applies to every box of the app (rights RIGHTS-B1).
const BoxSubjectPrefix = fileid.BoxSubjectPrefix

// ValidBoxApp is fileid.ValidBoxApp.
func ValidBoxApp(app string) bool { return fileid.ValidBoxApp(app) }

// ValidBoxWorkspace is fileid.ValidBoxWorkspace.
func ValidBoxWorkspace(id string) bool { return fileid.ValidBoxWorkspace(id) }

// BoxProfile is fileid.BoxProfile.
func BoxProfile(app, workspace string) (string, bool) { return fileid.BoxProfile(app, workspace) }

// BoxOfProfile is fileid.BoxOfProfile.
func BoxOfProfile(profile string) (string, bool) { return fileid.BoxOfProfile(profile) }

// ParseBoxSubject is fileid.ParseBoxSubject.
func ParseBoxSubject(program string) (app, workspace string, ok bool) {
	return fileid.ParseBoxSubject(program)
}

// ValidBoxSubject is fileid.ValidBoxSubject.
func ValidBoxSubject(program string) bool { return fileid.ValidBoxSubject(program) }

// ValidOneBoxSubject is fileid.ValidOneBoxSubject.
func ValidOneBoxSubject(program string) bool { return fileid.ValidOneBoxSubject(program) }

// ValidBoxAppSubject is fileid.ValidBoxAppSubject.
func ValidBoxAppSubject(program string) bool { return fileid.ValidBoxAppSubject(program) }

// ValidCallerProgram is fileid.ValidCallerProgram.
func ValidCallerProgram(program string) bool { return fileid.ValidCallerProgram(program) }

// BoxSubjectOf is the subject of the OA box a peer's process runs in,
// "box:<app>/<workspace>", read from its kernel-proven token (ID-O1). ok is
// false for a peer outside every box, a container that is no box among them,
// and a peer whose user is not proven by the kernel.
func BoxSubjectOf(p *Peer) (string, bool) {
	if p == nil {
		return "", false
	}
	u, err := p.User.AtLeast(ProofKernel)
	if err != nil || u.Container.Box == "" {
		return "", false
	}
	subject := BoxSubjectPrefix + u.Container.Box
	return subject, ValidOneBoxSubject(subject)
}

// ScopeProgram is the program a service keys a caller's own records by where
// it keys them by the caller's image: the clean absolute image path at
// pathProof, or for a process inside an OA box, the box's subject (ID-O1).
// Two boxes that run one image never share a scope, and neither shares one
// with that image run outside every box.
func ScopeProgram(p *Peer, pathProof Proof) (string, error) {
	if p == nil {
		return "", errors.New("identity: no peer")
	}
	path, err := p.Path.AtLeast(pathProof)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("identity: the program path is not absolute")
	}
	if subject, ok := BoxSubjectOf(p); ok {
		return subject, nil
	}
	return filepath.Clean(path), nil
}

// CleanScopeProgram is filepath.Clean for an image path and leaves a box
// subject as it is: Clean would turn its slash into a backslash on Windows.
func CleanScopeProgram(program string) string {
	if ValidOneBoxSubject(program) {
		return program
	}
	return filepath.Clean(program)
}

// BoxAppSubject is the app-level subject program of a box subject: "box:<app>"
// for "box:<app>/<workspace>". ok is false for an app-level subject itself and
// for any other spelling.
func BoxAppSubject(program string) (string, bool) {
	app, workspace, ok := ParseBoxSubject(program)
	if !ok || workspace == "" {
		return "", false
	}
	return BoxSubjectPrefix + app, true
}
