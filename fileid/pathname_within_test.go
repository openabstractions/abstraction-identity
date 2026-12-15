package fileid

import (
	"os"
	"testing"
)

func TestPathNameWithinSplitsOnThePlatformSeparators(t *testing.T) {
	if !PathNameWithin("/r/x", "/r") {
		t.Fatal("/r/x is below /r")
	}
	if PathNameWithin("/r", "/r") || PathNameWithin("/rx", "/r") {
		t.Fatal("a folder or a longer sibling name lies below the folder")
	}
	inside := PathNameWithin(`/r\x`, "/r")
	if want := os.PathSeparator == '\\'; inside != want {
		t.Fatalf(`PathNameWithin("/r\\x", "/r") = %v; a backslash separates only where it is the platform separator`, inside)
	}
}
