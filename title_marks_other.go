//go:build !windows && !darwin

package identity

// platformTitleMarks is empty: no vendor owns a mark on this platform.
var platformTitleMarks []TitleMark

func platformSigner(Code) string { return "" }
