//go:build darwin && !cgo

package identity

import (
	"errors"
	"os"
)

// ErrTeamRequirement is the definite answer of a team check.
var ErrTeamRequirement = errors.New("identity: the code does not carry this team's Apple-anchored signature")

// SelfTeamID needs the Security framework.
func SelfTeamID() (string, error) { return "", errors.New(whyNoCgo) }

// SelfSigner needs the Security framework.
func SelfSigner() (string, string, error) { return "", "", errors.New(whyNoCgo) }

// HeldFileHasTeam needs the Security framework.
func HeldFileHasTeam(*os.File, string) error { return errors.New(whyNoCgo) }

// HeldFileHasTeamIdentifier needs the Security framework.
func HeldFileHasTeamIdentifier(*os.File, string, string) error { return errors.New(whyNoCgo) }

// HeldFileSigner needs the Security framework.
func HeldFileSigner(*os.File) (string, string, error) { return "", "", errors.New(whyNoCgo) }

// SelfDevKey needs the Security framework.
func SelfDevKey() (DevKey, string, bool) { return DevKey{}, "", false }

// SelfCDHash needs the Security framework.
func SelfCDHash() (string, error) { return "", errors.New(whyNoCgo) }
