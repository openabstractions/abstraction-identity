//go:build windows

package identity

import (
	"sync"
	"time"

	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// A valid Authenticode verdict is also kept by the image file's content, so a
// later process started from the same unchanged file at the same path takes
// it without hashing the file and walking its chain again.
//
// The key holds everything the verdict depends on: the file's volume serial
// number, file ID and change-journal number, the image path the verification
// was given, CheckRevocation, and the development trust list and Developer
// Mode it was reached under. A file whose change number cannot be read keeps
// nothing. The image section of a running process keeps the file from being
// opened for writing, so the number read before and after the verification
// names the bytes it read; a number that moved keeps nothing.
//
// The value is the whole result: the Code with its signer and product
// identity, the Proof and the time of the original verification. A kept
// verdict answers as the per-instance verdict does: until
// codeVerdictRefreshAhead before codeVerdictLifetime from that time. A capture
// after that verifies again, and its result replaces the entry; a failed or
// not-valid result removes it. Only a valid verdict, a trusted Code without
// error, is ever kept: an embedded signature's or a catalog's, the Code says
// which. A change in this machine's trust that leaves the file unchanged, a
// catalog or root removed or a certificate revoked or expired, is seen by the
// first verification after the entry's answering time. The table lives in
// this process's memory only, holds at most codeVerdictLimit entries and
// starts empty when full.

type fileVerdictKey struct {
	file          fileIDInfo
	usn           uint64
	image         string
	revocation    revocationMode
	devTrust      uint64
	developerMode bool
}

type fileVerdict struct {
	code    Code
	verdict Proof
	at      time.Time
}

var fileVerdicts = struct {
	sync.Mutex
	entries map[fileVerdictKey]*fileVerdict
}{entries: map[fileVerdictKey]*fileVerdict{}}

// fileVerdictKeyOf is the content key of the open image file for a
// verification with instance key k.
func fileVerdictKeyOf(image windows.Handle, k codeVerdictKey) (fileVerdictKey, bool) {
	file, ok := fileIdentity(image)
	if !ok {
		return fileVerdictKey{}, false
	}
	usn, err := fileid.FileUSN(image)
	if err != nil {
		return fileVerdictKey{}, false
	}
	return fileVerdictKey{file: file, usn: usn, image: k.image, revocation: k.revocation, devTrust: k.devTrust, developerMode: k.developerMode}, true
}

// takeFileVerdict answers the verdict kept for fk while it answers.
func takeFileVerdict(fk fileVerdictKey) (Code, Proof, time.Time, bool) {
	fileVerdicts.Lock()
	defer fileVerdicts.Unlock()
	entry, ok := fileVerdicts.entries[fk]
	if !ok {
		return Code{}, ProofNone, time.Time{}, false
	}
	now := codeVerdictNow()
	if now.Before(entry.at) || now.Sub(entry.at) >= codeVerdictLifetime-codeVerdictRefreshAhead {
		delete(fileVerdicts.entries, fk)
		return Code{}, ProofNone, time.Time{}, false
	}
	return entry.code, entry.verdict, entry.at, true
}

// dropFileVerdict removes fk's entry after a failed or not-valid
// verification.
func dropFileVerdict(fk fileVerdictKey) {
	fileVerdicts.Lock()
	defer fileVerdicts.Unlock()
	delete(fileVerdicts.entries, fk)
}

// keepFileVerdict keeps a valid verdict reached at at for fk, when the
// image's key after the verification is still fk.
func keepFileVerdict(fk fileVerdictKey, image windows.Handle, k codeVerdictKey, code Code, verdict Proof, at time.Time) {
	if !code.Trusted {
		dropFileVerdict(fk)
		return
	}
	if after, ok := fileVerdictKeyOf(image, k); !ok || after != fk {
		return
	}
	fileVerdicts.Lock()
	defer fileVerdicts.Unlock()
	if len(fileVerdicts.entries) >= codeVerdictLimit {
		fileVerdicts.entries = map[fileVerdictKey]*fileVerdict{}
	}
	fileVerdicts.entries[fk] = &fileVerdict{code: code, verdict: verdict, at: at}
}
