//go:build darwin || linux

package fileid

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A program that swaps a folder in its own path for a link into another
// app's folder after its proof shares no file key with that app's program,
// and its subject never matches the other app's.
func TestSameSubjectProgramRefusesASwappedLink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "app")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(root, "own")
	if err := os.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(own, "bin")); err != nil {
		t.Fatal(err)
	}
	swapped := filepath.Join(own, "bin", "app")
	if ProgramKey(target) == "" {
		t.Fatalf("the real program %q has no key", target)
	}
	if key := ProgramKey(swapped); key != "" {
		t.Fatalf("a path through a link has key %q", key)
	}
	if SameSubjectProgram(swapped, target) {
		t.Fatalf("SameSubjectProgram(%q, %q) matched through a swapped link", swapped, target)
	}
	if !SameSubjectProgram(target, target) {
		t.Fatal("the real program does not match itself")
	}
	// The temporary folder's own spelling, under the fixed /var alias on
	// macOS, keeps its key and matches its real spelling.
	program := filepath.Join(t.TempDir(), "app")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(program)
	if err != nil {
		t.Fatal(err)
	}
	if ProgramKey(program) == "" || !SubjectPlace(program).SameSubject(SubjectPlace(real), nil, nil) {
		t.Fatalf("the temporary folder's spelling %q lost its key", program)
	}
}

// A program path that names a pipe with no writer answers at once: the key
// open never waits for the other end.
func TestProgramKeyDoesNotBlockOnAPipe(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(root, "app")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		ProgramKey(pipe)
		close(done)
	}()
	// A blocked open fails at go test's -timeout, which prints this
	// goroutine's stack inside ProgramKey.
	<-done
}
