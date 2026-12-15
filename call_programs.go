package identity

import (
	"context"
	"sync"

	"github.com/openabstractions/abstraction-identity/fileid"
)

// callPrograms holds the program file identities one call has read, by
// normalized program name.
type callPrograms struct {
	mu   sync.Mutex
	keys map[string]string
	// read holds what CallRemembered read once for the call, by key.
	read map[string]any
	// done is the call's end: once it closes, a context that outlived the
	// call reads every file again.
	done <-chan struct{}
}

type callProgramsKey struct{}

// WithCallPrograms returns ctx carrying a fresh record of the program file
// identities read under it. A call takes one when it starts: its decisions
// then read each program file's identity once. A decision that comes after a
// wait, such as for the person's answer, takes a fresh one and reads again.
//
// A ctx that never ends keeps no record: its decisions read every time.
func WithCallPrograms(ctx context.Context) context.Context {
	done := ctx.Done()
	if done == nil {
		return context.WithValue(ctx, callProgramsKey{}, (*callPrograms)(nil))
	}
	return context.WithValue(ctx, callProgramsKey{}, &callPrograms{keys: map[string]string{}, read: map[string]any{}, done: done})
}

// ForgetCallPrograms empties the record WithCallPrograms gave ctx, so the
// call's next decisions read each program file again. A call forgets after a
// wait: the file may have changed meanwhile.
func ForgetCallPrograms(ctx context.Context) {
	if c, _ := ctx.Value(callProgramsKey{}).(*callPrograms); c != nil {
		c.mu.Lock()
		clear(c.keys)
		clear(c.read)
		c.mu.Unlock()
	}
}

// callProgramKey is ProgramKey(program) for a normalized program, read once
// per call that WithCallPrograms started and read every time otherwise.
func callProgramKey(ctx context.Context, program string) string {
	c, _ := ctx.Value(callProgramsKey{}).(*callPrograms)
	if c == nil || ended(c.done) {
		return ProgramKey(program)
	}
	c.mu.Lock()
	key, ok := c.keys[program]
	c.mu.Unlock()
	if ok {
		return key
	}
	key = ProgramKey(program)
	c.mu.Lock()
	c.keys[program] = key
	c.mu.Unlock()
	return key
}

// CallRemembered is read() once per call that WithCallPrograms started, by
// key, and read() every time otherwise. A read that fails is not kept. A
// decision that observes a program file reads it through this, so the
// decisions of one call share one reading of the file.
func CallRemembered[T any](ctx context.Context, key string, read func() (T, bool)) (T, bool) {
	c, _ := ctx.Value(callProgramsKey{}).(*callPrograms)
	if c == nil || ended(c.done) {
		return read()
	}
	c.mu.Lock()
	kept, ok := c.read[key].(T)
	c.mu.Unlock()
	if ok {
		return kept, true
	}
	v, ok := read()
	if ok {
		c.mu.Lock()
		c.read[key] = v
		c.mu.Unlock()
	}
	return v, ok
}

// SameCallSubjectProgram is SameSubjectProgram with each side's file identity
// read through callProgramKey.
func SameCallSubjectProgram(ctx context.Context, a, b string) bool {
	return fileid.SameSubjectProgramKeyed(a, b, func(program string) string { return callProgramKey(ctx, program) })
}

func ended(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}
