//go:build !linux && !darwin

package fileid

// ChangeTimeSealed answers false: on this system no file system is known
// whose change time no program can set. Windows seals a file by its change
// journal instead.
func ChangeTimeSealed(int) bool { return false }
