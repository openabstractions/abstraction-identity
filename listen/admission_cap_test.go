package listen

import (
	"errors"
	"fmt"
	"testing"
)

// TestAdmissionRevokesAndHoldsItsCap: a revoked container leaves every
// endpoint of the admission, revoking one never admitted is no error, and the
// admission refuses a container past its cap with ErrAdmissionFull.
func TestAdmissionRevokesAndHoldsItsCap(t *testing.T) {
	a, err := OpenAdmission([]string{"fixture-cap-a", "fixture-cap-b"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	sid := func(i int) string { return fmt.Sprintf("S-1-15-2-1-2-3-4-5-6-%d", i) }
	for i := 0; i < maxAdmitted; i++ {
		if err := a.Admit(sid(i)); err != nil {
			t.Fatalf("container %d: %v", i, err)
		}
	}
	if err := a.Admit(sid(maxAdmitted)); !errors.Is(err, ErrAdmissionFull) {
		t.Fatalf("past the cap: %v", err)
	}
	if err := a.Revoke(sid(7), sid(99999)); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"fixture-cap-a", "fixture-cap-b"} {
		got := admittedContainers(endpoint)
		if len(got) != maxAdmitted-1 {
			t.Fatalf("%s admits %d", endpoint, len(got))
		}
		for _, s := range got {
			if s == sid(7) {
				t.Fatalf("%s still admits the revoked container", endpoint)
			}
		}
	}
	if err := a.Admit(sid(maxAdmitted)); err != nil {
		t.Fatalf("room freed by a revoke: %v", err)
	}
}
