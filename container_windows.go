//go:build windows

package identity

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The token information classes for AppContainer membership (winnt.h
// TOKEN_INFORMATION_CLASS), which golang.org/x/sys does not name.
const (
	tokenIsAppContainer  = 29
	tokenAppContainerSid = 31
)

var (
	userenvDLL         = windows.NewLazySystemDLL("userenv.dll")
	procDeriveSidOfBox = userenvDLL.NewProc("DeriveAppContainerSidFromAppContainerName")
)

// containerMappings is the key under the account's classes hive where Windows
// records each AppContainer profile's name (Moniker) by its SID.
const containerMappings = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings`

// readTokenContainer reads whether tok belongs to an AppContainer and, when it
// does, the container's SID. Both come from the kernel's token.
func readTokenContainer(tok windows.Token) (sid string, in bool, err error) {
	var is, n uint32
	if err := windows.GetTokenInformation(tok, tokenIsAppContainer, (*byte)(unsafe.Pointer(&is)), uint32(unsafe.Sizeof(is)), &n); err != nil {
		return "", false, fmt.Errorf("TokenIsAppContainer: %w", err)
	}
	if is == 0 {
		return "", false, nil
	}
	// TOKEN_APPCONTAINER_INFORMATION is one PSID pointing into the same
	// buffer, read the way GetTokenUser reads TOKEN_USER.
	n = 64
	var buf []byte
	for {
		buf = make([]byte, n)
		err := windows.GetTokenInformation(tok, tokenAppContainerSid, &buf[0], uint32(len(buf)), &n)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || n <= uint32(len(buf)) {
			return "", true, fmt.Errorf("TokenAppContainerSid: %w", err)
		}
	}
	p := (*struct{ sid *windows.SID })(unsafe.Pointer(&buf[0])).sid
	if p == nil || !p.IsValid() {
		return "", true, errors.New("TokenAppContainerSid: no valid SID")
	}
	return p.String(), true, nil
}

// selfAccount is this process's own account SID, read once: the account
// whose classes hive HKEY_CURRENT_USER holds.
var selfAccount = sync.OnceValue(func() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
})

// containerOf is the Container of a token whose AppContainer SID is sid, run
// by account. Box is set only when the profile name Windows records for sid
// in this account's own hive names an OA box and derives exactly sid
// (ID-O1): a name is accepted only as the preimage of the kernel's SID.
// A container of another account, or one whose name cannot be read or
// proven, is reported with an empty Box and a why.
func containerOf(account, sid string) (Container, string) {
	c := Container{Kind: "appcontainer", ID: sid}
	if account == "" || account != selfAccount() {
		return c, "the container belongs to another account, whose profile names this process does not read"
	}
	name, err := containerName(sid)
	if err != nil {
		return c, "the container's profile name could not be read (" + err.Error() + ")"
	}
	derived, err := deriveContainerSID(name)
	if err != nil {
		return c, "the container's profile name could not be checked (" + err.Error() + ")"
	}
	if derived != sid {
		return c, "the profile name Windows records for the container does not derive its SID"
	}
	if box, ok := BoxOfProfile(name); ok {
		c.Box = box
	}
	return c, ""
}

// containerName reads the profile name (Moniker) of the AppContainer sid
// from this account's hive.
func containerName(sid string) (string, error) {
	if !strings.HasPrefix(sid, "S-1-15-2-") || strings.ContainsAny(sid, `\/`) {
		return "", errors.New("not an AppContainer SID")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, containerMappings+`\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	name, _, err := k.GetStringValue("Moniker")
	return name, err
}

// deriveContainerSID is the SID Windows derives from an AppContainer profile
// name, whether or not the profile exists.
func deriveContainerSID(name string) (string, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	if err := procDeriveSidOfBox.Find(); err != nil {
		return "", err
	}
	var sid *windows.SID
	hr, _, _ := procDeriveSidOfBox.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&sid)))
	if hr != 0 {
		return "", fmt.Errorf("DeriveAppContainerSidFromAppContainerName: HRESULT 0x%08X", uint32(hr))
	}
	defer windows.FreeSid(sid)
	return sid.String(), nil
}
