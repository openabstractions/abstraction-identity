package fileid

import (
	"errors"
	"testing"
)

func TestOrdinalNameExtractionPreservesFileidFallback(t *testing.T) {
	for _, test := range []struct {
		a, b string
		same bool
	}{{"", "", true}, {"Name", "name", true}, {"K", "K", false}, {"x\xff", "x\xff", true}, {"x\xff", "X\xff", false}, {"x\xff", "x\xfe", false}, {"a\x00b", "A\x00B", true}} {
		if same := ordinalEqualIgnoringCase(test.a, test.b); same != test.same {
			t.Fatalf("%q %q: %v", test.a, test.b, same)
		}
	}
}

func TestSamePathNameWhenTheSystemCompareFails(t *testing.T) {
	saved := equalIgnoringCase
	t.Cleanup(func() { equalIgnoringCase = saved })
	equalIgnoringCase = func(string, string) (bool, error) { return false, errors.New("injected compare failure") }
	if !SamePathName(`C:\Users\Box\Work`, `c:\users\box\WORK`) {
		t.Fatal("a failed compare reported one name as two")
	}
	if !PathNameWithin(`C:\Users\Box\Work\notes`, `c:\users\box\work`) {
		t.Fatal("a failed compare let a path out of its folder")
	}
	if SamePathName(`C:\Users\Box\Work`, `C:\Users\Box\Other`) {
		t.Fatal("a failed compare reported two names as one")
	}
}
