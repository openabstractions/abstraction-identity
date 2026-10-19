//go:build darwin && cgo

package identity

/*
#cgo LDFLAGS: -lbsm
#include "process_instance_native.h"
*/
import "C"

import "fmt"

// processGeneration reads pid's pidversion from its task's kernel audit
// token now [ID-M8]. A refused or failed read is an error.
func processGeneration(pid int) (uint32, error) {
	if pid <= 0 || uint64(pid) > uint64(1<<31-1) {
		return 0, fmt.Errorf("%w: pid %d", ErrNotProven, pid)
	}
	var generation C.uint32_t
	if status := C.oa_process_generation(C.int32_t(pid), &generation); status != 0 {
		return 0, fmt.Errorf("%w: pid %d audit token read status %d", ErrNotProven, pid, int32(status))
	}
	return uint32(generation), nil
}
