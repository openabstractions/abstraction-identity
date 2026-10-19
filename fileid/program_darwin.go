package fileid

import (
	"path/filepath"
	"strings"
)

// On macOS the kernel names a running program by its real path, and /var,
// /tmp and /etc are fixed system links into /private. An XPC peer's path or
// a process lookup reports the /private spelling. A path a caller spelled
// through one of those three links, such as os.Executable under $TMPDIR,
// takes that same spelling here. Every other link is left to file identity
// (SameNormalizedSubjectProgram), as on Windows: a lookup that followed links
// after the proof would let a same-user program swap a folder in its own path
// for a link into another app's folder and take on that app's subject.
func init() {
	canonicalProgramPath = privateProgramPath
	aliasSpelling = privateProgramPath
}

// privateAliases are the fixed system links macOS keeps at the root.
var privateAliases = []string{"/var", "/tmp", "/etc"}

// privateProgramPath rewrites a /var, /tmp or /etc prefix of path to its
// /private form, by spelling alone. It reads no filesystem.
func privateProgramPath(path string) string {
	if !filepath.IsAbs(path) {
		return path
	}
	clean := filepath.Clean(path)
	for _, alias := range privateAliases {
		if clean == alias || strings.HasPrefix(clean, alias+"/") {
			return "/private" + clean
		}
	}
	return path
}
