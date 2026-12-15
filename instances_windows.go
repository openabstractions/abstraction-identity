//go:build windows

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/openabstractions/abstraction-identity/fileid"

	"golang.org/x/sys/windows"
)

// The process-instance record keeps each process's first identification for
// the life of the process: the image path it was first captured at and that
// image file's identity (volume serial number and 128-bit file ID). A later
// connection from the same instance is captured at that path, and its
// signature is verified from the file opened by its ID, even after the file
// was renamed or another file was put at the path. The record holds no file
// open.
//
// Each entry holds its own handle to the process, so the pid cannot be
// reused while the entry exists, and pid plus creation time name the
// instance. The entry leaves when the process handle is signaled at exit; a
// thread-pool wait delivers that signal. Past instanceLimit a connection is
// captured fresh, from the file the process runs confirmed and read by its
// identity as on a first capture, and kept nowhere.
var instanceLimit = 1024

type instanceKey struct {
	pid     uint32
	started int64
}

type instance struct {
	// proc is 0 in an entry kept nowhere, past instanceLimit.
	proc   windows.Handle
	path   string
	volume string
	file   fileIDInfo
	wait   windows.Handle
	id     uintptr

	hashed sync.Mutex
	sum    string
	size   int64

	spelling keptSpelling
}

func (e *instance) recordPath() string          { return e.path }
func (e *instance) keptSpelling() *keptSpelling { return &e.spelling }

// fileKey is the recorded image file's identity in fileid.FileKey's form.
func (e *instance) fileKey() (string, bool) {
	return e.file.key(), true
}

// digest is the SHA-256 and size of the recorded image file, read once by
// file identity. Processes started from one file share its fingerprint while
// the file keeps its change number (imageDigests).
func (e *instance) digest() (string, int64, bool) {
	e.hashed.Lock()
	defer e.hashed.Unlock()
	if e.sum != "" {
		return e.sum, e.size, true
	}
	if identityTestImageReadFailure(e.path) {
		return "", 0, false
	}
	// An open that lets no one write finds a file no one holds for writing,
	// a writable mapping included, and keeps that so while it is held. Only
	// such a file's fingerprint is looked up or kept.
	h := openRecordedImageShared(e.volume, e.file, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE)
	unwritten := h != 0
	if !unwritten {
		h = openRecordedImage(e.volume, e.file)
	}
	if h == 0 {
		return "", 0, false
	}
	// The file owns the handle from here and closes it.
	f := os.NewFile(uintptr(h), e.path)
	defer f.Close()
	var stamp imageStamp
	if unwritten {
		if usn, err := fileid.FileUSN(h); err == nil {
			stamp = imageStamp{file: e.file, usn: usn}
			if kept, ok := imageDigests.get(stamp); ok {
				e.sum, e.size = kept.sum, kept.size
				return e.sum, e.size, true
			}
		}
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", 0, false
	}
	imageHashes.Add(1)
	sum := sha256.New()
	n, err := io.Copy(sum, io.NewSectionReader(f, 0, info.Size()))
	if err != nil || n != info.Size() {
		return "", 0, false
	}
	e.sum, e.size = hex.EncodeToString(sum.Sum(nil)), n
	if stamp.usn != 0 {
		if usn, err := fileid.FileUSN(h); err == nil && usn == stamp.usn {
			imageDigests.put(stamp, imageSum{sum: e.sum, size: e.size})
		}
	}
	return e.sum, e.size, true
}

// imageStamp names one content of one image file: its volume serial number,
// 128-bit file ID and the change number the volume's journal gave it. NTFS
// and ReFS give a file a new change number on every data or attribute change,
// a rename and a write that puts its times back included, and no caller can
// set it. A file put at the program's path is another file with another ID.
type imageStamp struct {
	file fileIDInfo
	usn  uint64
}

type imageSum struct {
	sum  string
	size int64
}

// imageDigests keeps image fingerprints by imageStamp in this process's
// memory only, at most instanceLimit, and starts empty when full. A volume
// without a change journal, or a file someone holds for writing, keeps none.
var imageDigests imageDigestTable

type imageDigestTable struct {
	mu   sync.Mutex
	seen map[imageStamp]imageSum
}

func (t *imageDigestTable) get(stamp imageStamp) (imageSum, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.seen[stamp]
	return v, ok
}

func (t *imageDigestTable) put(stamp imageStamp, v imageSum) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil || len(t.seen) >= instanceLimit {
		t.seen = map[imageStamp]imageSum{}
	}
	t.seen[stamp] = v
}

// imageHashes counts image files hashed; tests read it.
var imageHashes atomic.Int64

// fileIDInfo is FILE_ID_INFO: the volume serial number and the 128-bit file
// ID.
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// key is the identity in fileid.FileKey's form.
func (f fileIDInfo) key() string {
	return fmt.Sprintf("%016x-%x", f.VolumeSerialNumber, f.FileID)
}

// fileIDDescriptor is FILE_ID_DESCRIPTOR with an ExtendedFileIdType ID.
type fileIDDescriptor struct {
	size   uint32
	kind   uint32
	fileID [16]byte
}

const (
	fileIDInfoClass    = 18
	extendedFileIDType = 2
)

var instances = struct {
	sync.Mutex
	byKey map[instanceKey]*instance
	byID  map[uintptr]instanceKey
	next  uintptr
}{byKey: map[instanceKey]*instance{}, byID: map[uintptr]instanceKey{}}

var (
	procRegisterWaitForSingleObject = modkernel32.NewProc("RegisterWaitForSingleObject")
	procUnregisterWait              = modkernel32.NewProc("UnregisterWait")
	procOpenFileByID                = modkernel32.NewProc("OpenFileById")
	instanceExitCallback            = windows.NewCallback(instanceExited)
)

const (
	waitInfinite      = 0xFFFFFFFF
	wtExecuteOnlyOnce = 0x00000008
)

// firstImage is the image path the process instance was first captured at
// and that image file opened by its ID, which the caller closes. On the
// instance's first capture it reads the identity of the file at path when
// the kernel confirms the process runs that file; past instanceLimit that
// capture serves this connection only. ok is false when the file could not
// be confirmed; the caller then reads path afresh. image is 0 when the
// file can no longer be opened by its ID; the caller then verifies at path,
// which fails for a moved image.
func firstImage(proc windows.Handle, pid uint32, started int64, path string) (first string, image windows.Handle, record *instance, ok bool) {
	if identityTestImageRecordFailure(path) {
		return "", 0, nil, false
	}
	key := instanceKey{pid: pid, started: started}
	instances.Lock()
	entry := instances.byKey[key]
	if entry == nil {
		instances.Unlock()
		entry = recordInstance(proc, key, path)
		if entry == nil {
			return "", 0, nil, false
		}
		if entry.proc == 0 {
			return entry.path, openRecordedImage(entry.volume, entry.file), entry, true
		}
		instances.Lock()
	}
	held := instances.byKey[key] == entry
	instances.Unlock()
	if !held {
		return "", 0, nil, false
	}
	return entry.path, openRecordedImage(entry.volume, entry.file), entry, true
}

// openRecordedImage opens the file whose identity is file on the volume
// mounted at volume, for reading, and confirms its identity.
func openRecordedImage(volume string, file fileIDInfo) windows.Handle {
	return openRecordedImageShared(volume, file, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

// openRecordedImageShared is openRecordedImage with the given share mode.
func openRecordedImageShared(volume string, file fileIDInfo, share uint32) windows.Handle {
	volumeW, err := windows.UTF16PtrFromString(volume)
	if err != nil {
		return 0
	}
	hint, err := windows.CreateFile(volumeW, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0
	}
	defer closeRecordHandle(hint)
	return openFileByID(hint, file, share)
}

// openFileByID opens the file whose identity is file, on the volume of the
// open file or folder hint, for reading with the given share mode, and
// confirms its identity.
func openFileByID(hint windows.Handle, file fileIDInfo, share uint32) windows.Handle {
	desc := fileIDDescriptor{size: uint32(unsafe.Sizeof(fileIDDescriptor{})), kind: extendedFileIDType, fileID: file.FileID}
	r, _, _ := procOpenFileByID.Call(uintptr(hint), uintptr(unsafe.Pointer(&desc)), uintptr(windows.GENERIC_READ),
		uintptr(share), 0, 0)
	h := windows.Handle(r)
	if h == windows.InvalidHandle || h == 0 {
		return 0
	}
	if got, ok := fileIdentity(h); !ok || got != file {
		closeRecordHandle(h)
		return 0
	}
	return h
}

// fileIdentity is the FILE_ID_INFO of an open file.
func fileIdentity(h windows.Handle) (fileIDInfo, bool) {
	var info fileIDInfo
	err := windows.GetFileInformationByHandleEx(h, fileIDInfoClass, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return info, err == nil
}

// recordInstance opens the image file at path, confirms it is the file the
// process runs, and keeps the instance until it exits. It returns the entry
// the record holds for key, which a concurrent capture may have added first,
// or past instanceLimit an entry kept nowhere.
func recordInstance(proc windows.Handle, key instanceKey, path string) *instance {
	pathW, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	// FILE_SHARE_DELETE keeps an updater free to rename or replace the file.
	image, err := windows.CreateFile(pathW, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil
	}
	file, known := fileIdentity(image)
	confirmed := known && stillSameImage(proc, image, path) == nil
	closeRecordHandle(image)
	if !confirmed {
		return nil
	}
	volumeW := make([]uint16, windows.MAX_LONG_PATH)
	if err := windows.GetVolumePathName(pathW, &volumeW[0], uint32(len(volumeW))); err != nil {
		return nil
	}
	volume := windows.UTF16ToString(volumeW)
	unkept := &instance{path: path, volume: volume, file: file}
	instances.Lock()
	full := len(instances.byKey) >= instanceLimit && instances.byKey[key] == nil
	instances.Unlock()
	if full {
		return unkept
	}
	// The caller's handle keeps the pid from reuse while this one opens; the
	// creation time confirms it names the same instance.
	held, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, key.pid)
	if err != nil {
		return nil
	}
	if started, err := processStartTime(held); err != nil || started.UnixNano() != key.started {
		closeRecordHandle(held)
		return nil
	}
	instances.Lock()
	if existing := instances.byKey[key]; existing != nil {
		instances.Unlock()
		closeRecordHandle(held)
		return existing
	}
	if len(instances.byKey) >= instanceLimit {
		instances.Unlock()
		closeRecordHandle(held)
		return unkept
	}
	instances.next++
	entry := &instance{proc: held, path: path, volume: volume, file: file, id: instances.next}
	instances.byKey[key] = entry
	instances.byID[entry.id] = key
	// The wait is registered under the lock, so its callback finds the entry.
	r, _, _ := procRegisterWaitForSingleObject.Call(uintptr(unsafe.Pointer(&entry.wait)), uintptr(held),
		instanceExitCallback, entry.id, waitInfinite, wtExecuteOnlyOnce)
	if r == 0 {
		delete(instances.byKey, key)
		delete(instances.byID, entry.id)
		instances.Unlock()
		closeRecordHandle(held)
		return nil
	}
	instances.Unlock()
	return entry
}

// instanceExited runs on a thread-pool thread when a recorded process exits
// and removes its entry.
func instanceExited(id, _ uintptr) uintptr {
	instances.Lock()
	key, ok := instances.byID[id]
	var entry *instance
	if ok {
		entry = instances.byKey[key]
		delete(instances.byKey, key)
		delete(instances.byID, id)
	}
	instances.Unlock()
	if entry != nil {
		// UnregisterWait returns at once from inside the callback.
		//unchecked: the one-shot wait has fired; a failed unregister leaves nothing to release
		procUnregisterWait.Call(uintptr(entry.wait))
		closeRecordHandle(entry.proc)
	}
	return 0
}

// recordedInstances is the number of instances the record holds.
func recordedInstances() int {
	instances.Lock()
	defer instances.Unlock()
	return len(instances.byKey)
}

// closeRecordHandle releases a handle the record opened.
func closeRecordHandle(h windows.Handle) {
	//unchecked: best-effort release of a record handle, no caller left to report a close failure to
	windows.CloseHandle(h)
}
