package identity

import "golang.org/x/sys/windows/registry"

// The Developer Mode value, and the machine policy that sets it: when the
// policy holds a value, Windows follows the policy and Settings locks the
// switch, so the policy decides.
const (
	developerPolicyKey = `SOFTWARE\Policies\Microsoft\Windows\Appx`
	developerUnlockKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock`
	developerValue     = "AllowDevelopmentWithoutDevLicense"
)

// machineValue reads a DWORD in HKLM's 64-bit view; ok is false when it is
// absent or unreadable. Tests replace it.
var machineValue = func(key, name string) (uint64, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return v, err == nil
}

func developerMachine() bool {
	if v, ok := machineValue(developerPolicyKey, developerValue); ok {
		return v == 1
	}
	v, ok := machineValue(developerUnlockKey, developerValue)
	return ok && v == 1
}
