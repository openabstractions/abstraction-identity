//go:build windows

package identity

import (
	"os"
	"strconv"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// holdContent opens the file f holds again by its file ID, sharing reading
// and deletion only, and reads its change number through that handle
// (closedChange). keep also files a digest read under the hold with the
// process-instance record's fingerprints (imageDigests).
func holdContent(f *os.File) (stamp string, still func() bool, release func(), keep func(string, int64)) {
	file, ok := fileIdentity(windows.Handle(f.Fd()))
	if !ok {
		return "", nil, nil, nil
	}
	h := openFileByID(windows.Handle(f.Fd()), file, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE)
	if h == 0 {
		return "", nil, nil, nil
	}
	release = func() { closeRecordHandle(h) }
	stamp, usn, still := closedChange(h, file)
	if stamp == "" {
		return "", nil, release, nil
	}
	keep = func(sum string, size int64) {
		imageDigests.put(imageStamp{file: file, usn: usn}, imageSum{sum: sum, size: size})
	}
	return stamp, still, release, keep
}

// heldStamp is closedChange read through f's own handle.
func heldStamp(f *os.File) (stamp string, still func() bool) {
	h := windows.Handle(f.Fd())
	file, ok := fileIdentity(h)
	if !ok {
		return "", nil
	}
	stamp, _, still = closedChange(h, file)
	return stamp, still
}

// closedChange is the content stamp of the file h names: its file ID and its
// change number, which counts only when the file's last journal record closed
// it, since a mapped view still open may write without a new one. still
// reports whether the number read through h is still that one, closed.
func closedChange(h windows.Handle, file fileIDInfo) (stamp string, usn uint64, still func() bool) {
	usn, closed, err := fileid.FileChange(h)
	if err != nil || !closed {
		return "", 0, nil
	}
	still = func() bool {
		now, closed, err := fileid.FileChange(h)
		return err == nil && closed && now == usn
	}
	return file.key() + "|" + strconv.FormatUint(usn, 10), usn, still
}
