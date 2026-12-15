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
// Application requirement and copies its Team ID and signing identifier.
// *anchored is 0 when the running code does not meet it: a development, App
// Store, ad hoc or unsigned build.
static OSStatus oa_self_team(char *team, int teamlen, char *ident, int identlen, int *anchored) {
	team[0] = '\0';
	ident[0] = '\0';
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
	CFStringRef i = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
	if (i == NULL || CFGetTypeID(i) != CFStringGetTypeID() || !CFStringGetCString(i, ident, identlen, kCFStringEncodingUTF8)) {
		ident[0] = '\0';
	}
	CFRelease(info);
	return errSecSuccess;
}

// oa_held_requirement checks the file held by fd against requirement, or its
// signature alone when requirement is NULL, every
// architecture with strict validation and no network access. The path the
// descriptor names now must name the same file before and after the check.
// oa_held_check is oa_held_requirement that, when team is not NULL and the
// file meets requirement, copies the signature's Team ID and signing
// identifier, each "" when the signature names none.
static OSStatus oa_held_check(int fd, const char *requirement, char *team, int teamlen, char *ident, int identlen) {
	if (team != NULL) {
		team[0] = '\0';
		ident[0] = '\0';
	}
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
	if (requirement != NULL) {
		st = oa_requirement(requirement, &req);
	}
	if (st == errSecSuccess) {
		st = SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSNoNetworkAccess, req);
		if (req != NULL) {
			CFRelease(req);
		}
	}
	if (st == errSecSuccess && team != NULL) {
		CFDictionaryRef info = NULL;
		st = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
		if (st == errSecSuccess && info != NULL) {
			CFStringRef t = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
			CFStringRef i = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
			if (t == NULL || CFGetTypeID(t) != CFStringGetTypeID() || !CFStringGetCString(t, team, teamlen, kCFStringEncodingUTF8)) {
				team[0] = '\0';
			}
			if (i == NULL || CFGetTypeID(i) != CFStringGetTypeID() || !CFStringGetCString(i, ident, identlen, kCFStringEncodingUTF8)) {
				ident[0] = '\0';
			}
			CFRelease(info);
		} else if (st == errSecSuccess) {
			st = errSecInternalComponent;
		}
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

// oa_self_requirement checks the running code against requirement, or its
// signature alone when requirement is NULL, and copies its signing
// identifier when ident is not NULL.
static OSStatus oa_self_requirement(const char *requirement, char *ident, int identlen) {
	if (ident != NULL) {
		ident[0] = '\0';
	}
	SecCodeRef self = NULL;
	OSStatus st = SecCodeCopySelf(kSecCSDefaultFlags, &self);
	if (st != errSecSuccess) {
		return st;
	}
	SecRequirementRef req = NULL;
	if (requirement != NULL) {
		st = oa_requirement(requirement, &req);
	}
	if (st == errSecSuccess) {
		st = SecCodeCheckValidity(self, kSecCSStrictValidate, req);
		if (req != NULL) {
			CFRelease(req);
		}
	}
	if (st == errSecSuccess && ident != NULL) {
		CFDictionaryRef info = NULL;
		st = SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info);
		if (st == errSecSuccess && info != NULL) {
			CFStringRef i = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
			if (i == NULL || CFGetTypeID(i) != CFStringGetTypeID() || !CFStringGetCString(i, ident, identlen, kCFStringEncodingUTF8)) {
				ident[0] = '\0';
			}
			CFRelease(info);
		} else if (st == errSecSuccess) {
			st = errSecInternalComponent;
		}
	}
	CFRelease(self);
	return st;
}

static OSStatus oa_held_requirement(int fd, const char *requirement) {
	return oa_held_check(fd, requirement, NULL, 0, NULL, 0);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"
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
	team, _, err := SelfSigner()
	return team, err
}

// SelfSigner reads the running code's Team ID and signing identifier from
// one validation against the Developer ID Application requirement. Both
// are "" when the running code does not meet it; identifier is also "" when
// the signature names no valid bundle id.
func SelfSigner() (team, identifier string, err error) {
	var t [64]C.char
	var i [256]C.char
	var anchored C.int
	if st := C.oa_self_team(&t[0], C.int(len(t)), &i[0], C.int(len(i)), &anchored); st != 0 {
		return "", "", fmt.Errorf("identity: the running code's signature could not be read: OSStatus %d", int32(st))
	}
	if anchored == 0 {
		return "", "", nil
	}
	team = C.GoString(&t[0])
	if !teamIDPattern.MatchString(team) {
		return "", "", nil
	}
	identifier = C.GoString(&i[0])
	if !validBundleID(identifier) {
		identifier = ""
	}
	return team, identifier, nil
}

// SelfDevKey is the development trust list entry whose listed certificate
// signed the running code, with the code's signing identifier. The
// operating system checks the running code against the entry's requirement
// (DevKeyRequirement). ok is false for code signed otherwise, ad hoc or
// unsigned.
func SelfDevKey() (key DevKey, identifier string, ok bool) {
	var i [256]C.char
	if C.oa_self_requirement(nil, &i[0], C.int(len(i))) != 0 {
		return DevKey{}, "", false
	}
	identifier = C.GoString(&i[0])
	keys, _ := DevTrustKeys()
	now := time.Now()
	for _, k := range keys {
		text, valid := DevKeyRequirement(k, identifier, now)
		if !valid {
			continue
		}
		requirement := C.CString(text)
		st := C.oa_self_requirement(requirement, nil, 0)
		C.free(unsafe.Pointer(requirement))
		if st == 0 {
			return k, identifier, true
		}
	}
	return DevKey{}, "", false
}

// heldDevKey is the development trust list entry whose listed certificate
// signed the file f holds under signing identifier, by the entry's
// requirement checked on the held file.
func heldDevKey(f *os.File, identifier string) (DevKey, bool, error) {
	keys, _ := DevTrustKeys()
	now := time.Now()
	for _, k := range keys {
		text, valid := DevKeyRequirement(k, identifier, now)
		if !valid {
			continue
		}
		switch err := heldFileMeets(f, text); {
		case err == nil:
			return k, true, nil
		case !errors.Is(err, ErrTeamRequirement):
			return DevKey{}, false, err
		}
	}
	return DevKey{}, false, nil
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
	return heldFileRequirement(f, team, "")
}

// HeldFileHasTeamIdentifier is HeldFileHasTeam that also requires the
// signing identifier to be identifier.
func HeldFileHasTeamIdentifier(f *os.File, team, identifier string) error {
	if !validBundleID(identifier) {
		return errors.New("identity: a signing identifier is required")
	}
	return heldFileRequirement(f, team, identifier)
}

func heldFileRequirement(f *os.File, team, identifier string) error {
	if f == nil || !teamIDPattern.MatchString(team) {
		return errors.New("identity: a held file and a Team ID are required")
	}
	text := `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "` + team + `"`
	if identifier != "" {
		text += ` and identifier "` + identifier + `"`
	}
	return heldFileMeets(f, text)
}

// heldFileMeets checks the file f holds against the requirement text under
// the held-file rules of HeldFileHasTeam.
func heldFileMeets(f *os.File, text string) error {
	requirement := C.CString(text)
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

// HeldFileSigner reads the Team ID and signing identifier of the file f
// holds when it meets the Developer ID Application requirement, under the
// held-file rules of HeldFileHasTeam. Both are "" for a file that does not
// meet it: unsigned, ad hoc or signed otherwise.
func HeldFileSigner(f *os.File) (team, identifier string, err error) {
	if f == nil {
		return "", "", errors.New("identity: a held file is required")
	}
	requirement := C.CString(`anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`)
	defer C.free(unsafe.Pointer(requirement))
	var t, i [256]C.char
	st := C.oa_held_check(C.int(f.Fd()), requirement, &t[0], C.int(len(t)), &i[0], C.int(len(i)))
	switch st {
	case 0:
	case C.errSecCSReqFailed, C.errSecCSUnsigned, C.errSecCSSignatureFailed, C.errSecCSBadResource, C.errSecCSSignatureInvalid:
		return "", "", nil
	default:
		return "", "", fmt.Errorf("identity: the held file's signature could not be read: OSStatus %d", int32(st))
	}
	team, identifier = C.GoString(&t[0]), C.GoString(&i[0])
	if !teamIDPattern.MatchString(team) || !validBundleID(identifier) {
		return "", "", nil
	}
	return team, identifier, nil
}

// verifyHeldFileCaptured validates the signature of the file f holds with
// the Security framework, under the held-file rules of HeldFileHasTeam, and
// answers as a peer's code is answered: an unsigned file is ProofUnsigned, a
// file that fails the caller's code requirement ProofUnmet, any other
// refused signature ProofInvalid. An accepted signature is ProofBound and
// Trusted; it names its team and signing identifier only when the file also
// meets PublisherRequirement for them, the check that makes the team one
// Apple issued. Ad hoc and development signatures name no publisher.
// SignerKeys stay empty.
func verifyHeldFileCaptured(f *os.File, opts *Options, keys *SignerKeys) (Code, Proof, error) {
	if keys != nil {
		*keys = SignerKeys{}
	}
	if f == nil {
		return Code{}, ProofNone, errors.New("identity: a held file is required")
	}
	var requirement *C.char
	if r := opts.codeRequirement(); r != "" {
		requirement = C.CString(r)
		defer C.free(unsafe.Pointer(requirement))
	}
	var t, i [256]C.char
	st := C.oa_held_check(C.int(f.Fd()), requirement, &t[0], C.int(len(t)), &i[0], C.int(len(i)))
	switch st {
	case 0:
	case C.errSecCSStaticCodeChanged, C.errSecCSStaticCodeNotFound, C.errSecAllocate, C.errSecInternalComponent:
		return Code{}, ProofNone, fmt.Errorf("identity: the held file's signature could not be read: OSStatus %d", int32(st))
	case C.errSecCSUnsigned:
		return Code{Status: "no signature"}, ProofUnsigned, nil
	default:
		return Code{Status: fmt.Sprintf("OSStatus %d", int32(st))}, verdictOf(st), nil
	}
	code := Code{Trusted: true, Status: "valid"}
	team, identifier := C.GoString(&t[0]), C.GoString(&i[0])
	if text, ok := PublisherRequirement(team, identifier); ok {
		switch err := heldFileMeets(f, text); {
		case err == nil:
			code = Code{Subject: "team " + team, TeamID: team, Product: identifier, TeamAnchored: true, Trusted: true, Status: "valid"}
		case !errors.Is(err, ErrTeamRequirement):
			return Code{}, ProofNone, err
		}
	}
	if !code.TeamAnchored && validBundleID(identifier) {
		key, ok, err := heldDevKey(f, identifier)
		if err != nil {
			return Code{}, ProofNone, err
		}
		if ok {
			// The certificate's own names are the developer's choice. The
			// signer names come from the list entry's publisher instead.
			name := DevPublisherSubjectPrefix + key.Publisher
			code = Code{Trusted: true, Status: "valid", Subject: name, Issuer: name, CommonName: name, Product: identifier, DevKeyID: key.KeyID, DevPublisher: key.Publisher}
		}
	}
	return code, ProofBound, nil
}
