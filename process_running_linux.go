package identity

import (
	"bytes"
	"os"
	"strconv"
)

// processEnded reports whether pid names a process that has exited and that
// its parent has not collected: its state in /proc/<pid>/stat is Z (zombie)
// or X (dead).
func processEnded(pid int) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	// The state follows the command name, which closes with the last ')'.
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 || end+2 >= len(stat) {
		return false
	}
	state := stat[end+2]
	return state == 'Z' || state == 'X'
}
