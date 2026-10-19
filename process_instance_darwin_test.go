//go:build darwin && cgo

package identity

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// instanceChild starts this test binary in role, connected by pipes, and
// waits for its first line.
func instanceChild(t *testing.T, role string) (*exec.Cmd, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestDarwinInstanceChild$")
	cmd.Env = append(os.Environ(), "OA_IDENTITY_INSTANCE_ROLE="+role)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
	lines := bufio.NewReader(out)
	if line, err := lines.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child first line %q, %v", line, err)
	}
	return cmd, in, lines
}

// TestDarwinInstanceChild is the child of the instance tests; it does
// nothing when run directly. "exec" execs the same image once a line
// arrives; "execed" and "wait" hold until stdin closes.
func TestDarwinInstanceChild(t *testing.T) {
	switch os.Getenv("OA_IDENTITY_INSTANCE_ROLE") {
	case "":
		return
	case "exec":
		os.Stdout.WriteString("ready\n")
		bufio.NewReader(os.Stdin).ReadString('\n')
		env := append(os.Environ(), "OA_IDENTITY_INSTANCE_ROLE=execed")
		exe, _ := os.Executable()
		syscall.Exec(exe, []string{exe, "-test.run=^TestDarwinInstanceChild$"}, env)
		os.Exit(2)
	case "execed", "wait":
		os.Stdout.WriteString("ready\n")
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
}

// TestDarwinInstanceAfterExecIsAnother: a child that execs the same image
// keeps its pid and becomes another instance (ID-M8).
func TestDarwinInstanceAfterExecIsAnother(t *testing.T) {
	cmd, in, lines := instanceChild(t, "exec")
	before, err := ProcessInstance(cmd.Process)
	if err != nil || before.Generation == 0 {
		t.Fatalf("ProcessInstance before exec = %+v, %v", before, err)
	}
	if err := SameProcessInstance(Process{PID: before.PID}, before); err != nil {
		t.Fatalf("the instance before exec: %v", err)
	}
	if _, err := in.Write([]byte("exec\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := lines.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("execed child line %q, %v", line, err)
	}
	if err := SameProcessInstance(Process{PID: before.PID}, before); err == nil {
		t.Fatal("the pid after exec matched the instance read before it")
	}
	after, err := ProcessInstance(cmd.Process)
	if err != nil || after.Generation == 0 || after.Generation == before.Generation {
		t.Fatalf("ProcessInstance after exec = %+v, %v; before %+v", after, err, before)
	}
}

// TestDarwinInstanceAfterExitIsAnother: once a child is reaped, the fresh
// read of its instance fails (ID-M8).
func TestDarwinInstanceAfterExitIsAnother(t *testing.T) {
	cmd, in, _ := instanceChild(t, "wait")
	instance, err := ProcessInstance(cmd.Process)
	if err != nil || instance.Generation == 0 {
		t.Fatalf("ProcessInstance = %+v, %v", instance, err)
	}
	in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := SameProcessInstance(Process{PID: instance.PID}, instance); err == nil {
		t.Fatal("a reaped child's instance matched")
	}
}
