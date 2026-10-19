//go:build windows || darwin

package identity

import "errors"

func hideSelf() error { return errors.New("PR_SET_DUMPABLE is Linux-only") }
