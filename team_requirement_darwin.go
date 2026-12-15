//go:build darwin && cgo

package identity

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

// oa_requirement makes the requirement text's SecRequirementRef.
static OSStatus oa_requirement(const char *text, SecRequirementRef *out) {
	CFStringRef s = CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
	if (s == NULL) {
		return errSecAllocate;
	}
	OSStatus st = SecRequirementCreateWithString(s, kSecCSDefaultFlags, out);
	CFRelease(s);
	return st;
}

// oa_self_team validates the running code against the Developer ID
// Application requirement and copies its Team ID. *anchored is 0 when the
// running code does not meet it: a development, App Store, ad hoc or
// unsigned build.
static OSStatus oa_self_team(char *team, int teamlen, int *anchored) {
	team[0] = '\0';
	*anchored = 0;
	SecCodeRef self = NULL;
	OSStatus st = SecCodeCopySelf(kSecCSDefaultFlags, &self);
	if (st != errSecSuccess) {
		return st;
	}
	SecRequirementRef req = NULL;
	st = oa_requirement("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists", &req);
	if (st != errSecSuccess) {
		CFRelease(self);
		return st;
	}
	st = SecCodeCheckValidity(self, kSecCSStrictValidate, req);
	CFRelease(req);
	if (st == errSecCSReqFailed || st == errSecCSUnsigned) {
		CFRelease(self);
		return errSecSuccess;
	}
	if (st != errSecSuccess) {
		CFRelease(self);
		return st;
	}
	CFDictionaryRef info = NULL;
	st = SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info);
	CFRelease(self);
	if (st != errSecSuccess || info == NULL) {
		return st != errSecSuccess ? st : errSecInternalComponent;
	}
	CFStringRef t = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
	if (t != NULL && CFGetTypeID(t) == CFStringGetTypeID() && CFStringGetCString(t, team, teamlen, kCFStringEncodingUTF8)) {
		*anchored = 1;
	}
	CFRelease(info);
	return errSecSuccess;
}

// oa_held_requirement checks the file held by fd against requirement, every
// architecture with strict validation and no network access. The path the
// descriptor names now must name the same file before and after the check.
static OSStatus oa_held_requirement(int fd, const char *requirement) {
	char path[MAXPATHLEN];
	if (fcntl(fd, F_GETPATH, path) == -1) {
		return errSecCSStaticCodeNotFound;
	}
	struct stat held, before, after;
	if (fstat(fd, &held) != 0 || lstat(path, &before) != 0 || !S_ISREG(before.st_mode) ||
		held.st_dev != before.st_dev || held.st_ino != before.st_ino) {
		return errSecCSStaticCodeChanged;
	}
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
	if (url == NULL) {
		return errSecAllocate;
	}
	SecStaticCodeRef code = NULL;
	OSStatus st = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
	CFRelease(url);
	if (st != errSecSuccess) {
		return st;
	}
	SecRequirementRef req = NULL;
	st = oa_requirement(requirement, &req);
	if (st == errSecSuccess) {
		st = SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSNoNetworkAccess, req);
		CFRelease(req);
	}
	CFRelease(code);
	struct stat now;
	if (fstat(fd, &now) != 0 || now.st_dev != held.st_dev || now.st_ino != held.st_ino || now.st_size != held.st_size ||
		now.st_ctimespec.tv_sec != held.st_ctimespec.tv_sec || now.st_ctimespec.tv_nsec != held.st_ctimespec.tv_nsec ||
		lstat(path, &after) != 0 || after.st_dev != held.st_dev || after.st_ino != held.st_ino) {
		return errSecCSStaticCodeChanged;
	}
	return st;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"unsafe"
)

// ErrTeamRequirement is the definite answer of a team check: the code does
// not meet "anchor apple generic" with the team's leaf OU, or it is
// unsigned.
var ErrTeamRequirement = errors.New("identity: the code does not carry this team's Apple-anchored signature")

var teamIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// SelfTeamID is the running code's Team ID when it meets the Developer ID
// Application requirement, read through SecCodeCopySelf; "" for a
// development, App Store, ad hoc or unsigned build.
func SelfTeamID() (string, error) {
	var team [64]C.char
	var anchored C.int
	if st := C.oa_self_team(&team[0], C.int(len(team)), &anchored); st != 0 {
		return "", fmt.Errorf("identity: the running code's signature could not be read: OSStatus %d", int32(st))
	}
	if anchored == 0 {
		return "", nil
	}
	id := C.GoString(&team[0])
	if !teamIDPattern.MatchString(id) {
		return "", nil
	}
	return id, nil
}

// HeldFileHasTeam checks the file f holds against the code requirement of
// a Developer ID Application signature of team: anchored to Apple, the
// Developer ID intermediate, the Developer ID Application leaf and the
// leaf's OU equal to team, every architecture under strict validation. The
// held file's device, inode, size and status-change time must stay as they
// were across the check. It answers nil when the file meets
// it and ErrTeamRequirement when the file definitely does not; any other
// error leaves the answer unknown.
func HeldFileHasTeam(f *os.File, team string) error {
	if f == nil || !teamIDPattern.MatchString(team) {
		return errors.New("identity: a held file and a Team ID are required")
	}
	requirement := C.CString(`anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "` + team + `"`)
	defer C.free(unsafe.Pointer(requirement))
	st := C.oa_held_requirement(C.int(f.Fd()), requirement)
	switch st {
	case 0:
		return nil
	case C.errSecCSReqFailed, C.errSecCSUnsigned, C.errSecCSSignatureFailed, C.errSecCSBadResource, C.errSecCSSignatureInvalid:
		return fmt.Errorf("%w: OSStatus %d", ErrTeamRequirement, int32(st))
	}
	return fmt.Errorf("identity: the team requirement could not be checked: OSStatus %d", int32(st))
}
