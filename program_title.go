package identity

import "strings"

// ProgramFileTitle formats a program's file name or MSIX family for display.
// The title grants nothing.
func ProgramFileTitle(path string) string {
	if strings.ContainsAny(path, "\x00\r\n") {
		return ""
	}

	name := path
	family, packaged := strings.CutPrefix(path, PackagedProgramPrefix)
	if packaged {
		if !ValidSubjectProgram(path) {
			return ""
		}
		name, _, _ = strings.Cut(family, "_")
	} else if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		name = path[i+1:]
	}

	if !packaged && len(name) > len(".exe") && strings.EqualFold(name[len(name)-len(".exe"):], ".exe") {
		name = name[:len(name)-len(".exe")]
	}
	if name != "" && name == strings.ToLower(name) && name[0] >= 'a' && name[0] <= 'z' {
		name = string(name[0]-('a'-'A')) + name[1:]
	}
	return name
}
