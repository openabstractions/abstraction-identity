package identity

import "golang.org/x/sys/windows"

// processEnded reports whether pid names a process that has ended. Windows
// keeps an ended process, with its id and times, while any program holds a
// handle to it. A process whose end cannot be waited on, such as an elevated
// one, answers by its exit code; code 259 then reads as running.
func processEnded(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err == nil {
		defer windows.CloseHandle(h)
		alive, err := windowsProcessAlive(h)
		return err == nil && !alive
	}
	if h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)); err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code != stillActive
}
