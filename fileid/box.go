package fileid

import "strings"

// BoxSubjectPrefix starts the subject program of a process inside an OA box
// (identity ID-O1): "box:<app>/<workspace>" for one box, and "box:<app>" for
// the rule that applies to every box of the app (rights RIGHTS-B1).
const BoxSubjectPrefix = "box:"

// boxProfilePrefix starts the operating-system name of an OA box: the
// AppContainer profile "oa.app.<app>.<workspace>" on Windows.
const boxProfilePrefix = "oa.app."

// boxWorkspaceLen is the length of a workspace id: 16 lower-case hex digits.
const boxWorkspaceLen = 16

// maxBoxApp keeps a box's profile name within CreateAppContainerProfile's 64
// characters: "oa.app." + app + "." + 16 workspace digits.
const maxBoxApp = 64 - len(boxProfilePrefix) - 1 - boxWorkspaceLen

// ValidBoxApp reports whether app can name an OA box's application: 1 to 40
// lower-case ASCII letters, digits and hyphens, not starting with a hyphen.
func ValidBoxApp(app string) bool {
	if app == "" || len(app) > maxBoxApp || app[0] == '-' {
		return false
	}
	for i := 0; i < len(app); i++ {
		c := app[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ValidBoxWorkspace reports whether id is a workspace id: exactly 16
// lower-case hex digits.
func ValidBoxWorkspace(id string) bool {
	if len(id) != boxWorkspaceLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// BoxProfile is the operating-system name of the box of app in workspace:
// "oa.app.<app>.<workspace>". ok is false for an invalid app or workspace.
func BoxProfile(app, workspace string) (string, bool) {
	if !ValidBoxApp(app) || !ValidBoxWorkspace(workspace) {
		return "", false
	}
	return boxProfilePrefix + app + "." + workspace, true
}

// BoxOfProfile reads the box a profile name names, "<app>/<workspace>". ok is
// false for every other name, among them "oa.app.<app>" alone and a label
// that is not a 16-digit workspace id.
func BoxOfProfile(profile string) (string, bool) {
	rest, found := strings.CutPrefix(profile, boxProfilePrefix)
	if !found {
		return "", false
	}
	app, workspace, found := strings.Cut(rest, ".")
	if !found || !ValidBoxApp(app) || !ValidBoxWorkspace(workspace) {
		return "", false
	}
	return app + "/" + workspace, true
}

// ParseBoxSubject reads a box subject program: "box:<app>/<workspace>" gives
// app and workspace, and "box:<app>", the rule for every box of the app,
// gives app and an empty workspace. ok is false for any other spelling.
func ParseBoxSubject(program string) (app, workspace string, ok bool) {
	rest, found := strings.CutPrefix(program, BoxSubjectPrefix)
	if !found {
		return "", "", false
	}
	app, workspace, hasWorkspace := strings.Cut(rest, "/")
	if !ValidBoxApp(app) || hasWorkspace && !ValidBoxWorkspace(workspace) {
		return "", "", false
	}
	return app, workspace, true
}

// ValidBoxSubject reports whether program is a box subject program,
// ParseBoxSubject's grammar.
func ValidBoxSubject(program string) bool {
	_, _, ok := ParseBoxSubject(program)
	return ok
}

// ValidOneBoxSubject reports whether program names one box,
// "box:<app>/<workspace>": the subject program of a process inside it.
func ValidOneBoxSubject(program string) bool {
	_, workspace, ok := ParseBoxSubject(program)
	return ok && workspace != ""
}

// ValidBoxAppSubject reports whether program names every box of one app,
// "box:<app>": the subject a rule for all of the app's boxes names (rights
// RIGHTS-B1) and the target of a first-use question about a box (asks
// ASK-B1).
func ValidBoxAppSubject(program string) bool {
	_, workspace, ok := ParseBoxSubject(program)
	return ok && workspace == ""
}

// ValidCallerProgram reports whether program is a subject program a caller
// can have: ValidSubjectProgram's, or the subject of one box. A store that
// keys a caller's own records by its program accepts both; a box never
// passes ValidSubjectProgram itself, so validators of actors and stored
// rules keep refusing it.
func ValidCallerProgram(program string) bool {
	return ValidSubjectProgram(program) || ValidOneBoxSubject(program)
}
