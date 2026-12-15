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

// HeldFileHasTeam needs the Security framework.
func HeldFileHasTeam(*os.File, string) error { return errors.New(whyNoCgo) }
