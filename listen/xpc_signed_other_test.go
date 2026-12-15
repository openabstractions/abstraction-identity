//go:build !darwin || !cgo

package listen

import "testing"

func skipUnsignedXPC(t *testing.T) {}
