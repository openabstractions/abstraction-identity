//go:build linux

package identity

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// serveInheritedListener accepts on fd 3, the listener the helper inherited,
// and holds each connection open.
func serveInheritedListener(_ string, relisten bool) {
	if relisten && syscall.Listen(3, 8) != nil {
		os.Exit(2)
	}
	l, err := net.FileListener(os.NewFile(3, "inherited"))
	if err != nil {
		os.Exit(2)
	}
	os.Stdout.WriteString("serving\n")
	var held []net.Conn
	for {
		c, err := l.Accept()
		if err != nil {
			os.Exit(0)
		}
		held = append(held, c)
	}
}

// startWithInheritedListener creates, binds and listens on an AF_UNIX socket
// with close-on-exec, starts the helper with it as fd 3 and closes this
// process's copy.
func startWithInheritedListener(t *testing.T, path string, relisten bool) *exec.Cmd {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 8); err != nil {
		syscall.Close(fd)
		t.Fatal(err)
	}
	listener := os.NewFile(uintptr(fd), "listener")
	defer listener.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestInheritedServerHelperProcess$")
	child.Env = append(os.Environ(), inheritedServerEnv+"=3")
	if relisten {
		child.Env = append(child.Env, relistenEnv+"=1")
	}
	child.ExtraFiles = []*os.File{listener}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "serving" {
		_ = child.Process.Kill()
		t.Fatalf("the helper did not serve the inherited listener: %q %v", line, err)
	}
	return child
}

// ID-T8, inherited endpoint, Linux: an engine that calls listen(2) again on
// its inherited listener becomes the process the kernel records; it is
// admitted as a member of the engine's job and refused by a job that does
// not hold it.
func TestBindInheritedUnixServerAdmitsAJobMemberThatListensAgain(t *testing.T) {
	path := socketPath(t)
	child := handOver(t, path, true)
	conn := dialInherited(t, path)
	binding, err := BindInheritedUnixServer(conn, jobOf(child))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := binding.Peer()
	binding.Close()
	if err != nil {
		t.Fatal(err)
	}
	if process, _ := peer.Process.Get(); process.PID != child.Process.Pid {
		t.Fatalf("the kernel named pid %d; the engine that listened again is %d", process.PID, child.Process.Pid)
	}
	other := dialInherited(t, path)
	if b, err := BindInheritedUnixServer(other, noJob); !errors.Is(err, ErrPeerMoved) {
		if b != nil {
			b.Close()
		}
		t.Fatalf("an engine outside the job: %v; wanted ErrPeerMoved", err)
	}
}
