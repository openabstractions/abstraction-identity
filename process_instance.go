package identity

import (
	"errors"
	"fmt"
)

// errNoGeneration is processGeneration's answer on a build whose platform
// keeps no pidversion.
var errNoGeneration = errors.New("identity: this platform keeps no pidversion")

// SameProcessInstance reports whether observed is the process instance that
// expected names, or why it is not [ID-M8]. On macOS an instance is the pair
// of pid and pidversion (Generation); elsewhere it is the pair of pid and
// creation time.
//
// Precondition: observed comes from a binding of a message received on a
// connection opened after expected was read. The rules, in order:
//
//  1. A different PID is a mismatch.
//  2. When both carry a Generation, the Generations must be equal and
//     StartTime is not compared.
//  3. When only expected carries a Generation, a fresh read taken now must
//     show that expected.PID still carries expected.Generation. A refused or
//     failed read is a mismatch, and so is every platform without pidversions.
//  4. When expected carries no Generation, both StartTimes must be nonzero
//     and equal. An XPC peer reports no StartTime, so such an expectation
//     never matches one.
func SameProcessInstance(observed, expected Process) error {
	if expected.PID <= 0 || observed.PID != expected.PID || observed.Recycled {
		return fmt.Errorf("identity: process instance mismatch: pid %d, expected pid %d", observed.PID, expected.PID)
	}
	switch {
	case expected.Generation != 0 && observed.Generation != 0:
		if observed.Generation != expected.Generation {
			return fmt.Errorf("identity: process instance mismatch: pid %d pidversion %d, expected %d", observed.PID, observed.Generation, expected.Generation)
		}
		return nil
	case expected.Generation != 0:
		read, err := processGeneration(expected.PID)
		if err != nil {
			return fmt.Errorf("identity: process instance mismatch: pid %d expected pidversion %d, read failed: %w", expected.PID, expected.Generation, err)
		}
		if read != expected.Generation {
			return fmt.Errorf("identity: process instance mismatch: pid %d pidversion %d read, expected %d", expected.PID, read, expected.Generation)
		}
		return nil
	case expected.StartTime.IsZero():
		return fmt.Errorf("identity: process instance mismatch: the expectation for pid %d carries neither a pidversion nor a start time", expected.PID)
	case observed.StartTime.IsZero():
		return fmt.Errorf("identity: process instance mismatch: pid %d reports no start time and the expectation lacks a pidversion", observed.PID)
	case !observed.StartTime.Equal(expected.StartTime):
		return fmt.Errorf("identity: process instance mismatch: pid %d started %s, expected %s", observed.PID, observed.StartTime, expected.StartTime)
	}
	return nil
}
