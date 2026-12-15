//go:build !windows

package identity

import (
	"context"
	"fmt"
	"runtime"
)

// processInstancesOfImage cannot list processes on this platform yet: the
// answer is "not known", never an empty list.
func processInstancesOfImage(context.Context, string, string) ([]Process, error) {
	return nil, fmt.Errorf("%w: listing the processes of an image on %s", ErrNoBinding, runtime.GOOS)
}
