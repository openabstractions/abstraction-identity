package identity

import (
	"os"
	"path/filepath"
	"time"
)

// imageCode is the Code of the image process pid runs, read through
// /proc/<pid>/exe, which opens the file the kernel executed whatever its
// name now names, and signed by link's detached signature, link.p7s. The
// caller checks the pidfd after the read. An image that cannot be opened
// reads as unsigned.
func imageCode(pid int, link string) (Code, Proof) {
	f, err := os.Open("/proc/" + itoa(pid) + "/exe")
	if err != nil {
		return Code{Status: "the image could not be opened: " + err.Error()}, ProofUnsigned
	}
	defer f.Close()
	return detachedCode(f, filepath.Base(link), link+DetachedSignatureSuffix, time.Now())
}
