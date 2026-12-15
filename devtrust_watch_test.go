package identity

import "testing"

// seen stands in for a list read earlier, so a reread that finds the
// folder's own list finds another list.
var seen = []DevKey{{KeyID: "00", Platform: "windows"}}

// A reported change rereads the list and moves the generation when the list
// it finds differs; without one the list is read once.
func TestDevTrustGenerationMovesOnChange(t *testing.T) {
	l := &devTrustList{}
	folder := t.TempDir()
	_, first := l.current(folder)
	if _, again := l.current(folder); again != first {
		t.Fatal("the list was read again without a change")
	}
	saved := devTrust
	devTrust = l
	t.Cleanup(func() { devTrust = saved })
	l.keys = seen
	DevTrustChanged()
	if _, next := l.current(folder); next == first {
		t.Fatal("the generation did not move after a change")
	}
}

// While no watch reports changes, every use rereads the list: a reread that
// finds another list moves the generation, and one that finds the same list
// keeps it, so verdicts reached under it stay reusable. Once a watch is armed
// the list is read once per reported change.
func TestUnwatchedDevTrustRereadsAtEveryUse(t *testing.T) {
	saved := devTrust
	devTrust = &devTrustList{unwatched: true}
	t.Cleanup(func() { devTrust = saved })
	folder := t.TempDir()
	_, first := devTrust.current(folder)
	devTrust.keys = seen
	_, reread := devTrust.current(folder)
	if reread == first {
		t.Fatal("an unwatched list was not read again")
	}
	if _, same := devTrust.current(folder); same != reread {
		t.Fatal("an unchanged list moved the generation")
	}
	SetDevTrustWatched(true)
	_, armed := devTrust.current(folder)
	devTrust.keys = seen
	if _, again := devTrust.current(folder); again != armed {
		t.Fatal("a watched list was read again without a change")
	}
	SetDevTrustWatched(false)
	if _, again := devTrust.current(folder); again == armed {
		t.Fatal("a list whose watch ended was not read again")
	}
}
