package identity

// DeveloperMachine reports a machine its administrator made a developer
// machine through the operating system's own setting. On Windows it is
// Developer Mode: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock
// AllowDevelopmentWithoutDevLicense = 1, which only an administrator sets.
// The machine policy's value of the same name under
// HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx decides when present. It is
// read on each call and never cached. On macOS
// the signal is Developer Tools security (DevToolsSecurity), not yet read
// here; there and on Linux it reports false.
func DeveloperMachine() bool { return developerMachine() }
