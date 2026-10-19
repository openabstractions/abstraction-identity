//go:build windows

package identity

// operatingSystemProgram reports a program under the Windows directory. The
// operating system's own programs share one signer and one product name
// ("Microsoft® Windows® Operating System"), so a publisher subject would make
// a rule for one of them a rule for all; they keep their path subjects, and
// Windows updates them in place.
func operatingSystemProgram(program string) bool {
	dir, err := windowsDirectory()
	if err != nil {
		return true
	}
	return underDirectory(CanonicalProgramPath(program), dir)
}
