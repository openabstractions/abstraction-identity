package identity

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestCallProgramsReadOncePerCall replaces a program file between two calls
// and during one call. The call that started before the change keeps the
// identity it read until it waits; the next call, and the same call after
// its wait, read the new file.
func TestCallProgramsReadOncePerCall(t *testing.T) {
	program := filepath.Join(t.TempDir(), "app.exe")
	write := func() {
		t.Helper()
		os.Remove(program)
		if err := os.WriteFile(program, []byte("image"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	// Keep the first file alive so the replacement cannot take its id.
	held := program + ".old"
	program = NormalizeSubjectProgram(program)
	call, end := context.WithCancel(context.Background())
	defer end()
	first := WithCallPrograms(call)
	outlived := context.WithoutCancel(first)
	before := callProgramKey(first, program)
	if before == "" {
		t.Skip("no file identity on this platform")
	}
	if err := os.Rename(program, held); err != nil {
		t.Fatal(err)
	}
	write()
	if got := callProgramKey(first, program); got != before {
		t.Fatal("one call read the program file twice")
	}
	next, endNext := context.WithCancel(context.Background())
	defer endNext()
	second := WithCallPrograms(next)
	if got := callProgramKey(second, program); got == before || got == "" {
		t.Fatalf("the next call decided on the old file: %q", got)
	}
	if got := callProgramKey(outlived, program); got != before {
		t.Fatal("a context derived during the call read again before the call ended")
	}
	end()
	if got := callProgramKey(outlived, program); got == before {
		t.Fatal("a context that outlived its call kept the call's file identity")
	}
	ForgetCallPrograms(first)
	if got := callProgramKey(first, program); got == before {
		t.Fatal("the call read the old file after its wait")
	}
}

// TestCallRememberedReadsOncePerCall reads once per call, again after the
// call's wait (ForgetCallPrograms) and once the call ended, and keeps no
// failed read.
func TestCallRememberedReadsOncePerCall(t *testing.T) {
	reads := 0
	read := func(ok bool) func() (int, bool) {
		return func() (int, bool) { reads++; return reads, ok }
	}
	call, end := context.WithCancel(context.Background())
	ctx := WithCallPrograms(call)
	if v, _ := CallRemembered(ctx, "k", read(false)); v != 1 {
		t.Fatalf("first read %d", v)
	}
	if v, _ := CallRemembered(ctx, "k", read(true)); v != 2 {
		t.Fatal("a failed read was kept")
	}
	if v, _ := CallRemembered(ctx, "k", read(true)); v != 2 {
		t.Fatal("one call read twice")
	}
	ForgetCallPrograms(ctx)
	if v, _ := CallRemembered(ctx, "k", read(true)); v != 3 {
		t.Fatal("the call kept its reading after its wait")
	}
	end()
	if v, _ := CallRemembered(ctx, "k", read(true)); v != 4 {
		t.Fatal("a reading outlived its call")
	}
}
