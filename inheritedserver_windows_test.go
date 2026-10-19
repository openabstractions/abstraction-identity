//go:build windows

package identity

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

var procAccept = windows.NewLazySystemDLL("ws2_32.dll").NewProc("accept")

// serveInheritedListener accepts on the inherited listener handle and holds
// each connection open.
func serveInheritedListener(handle string, relisten bool) {
	h, err := strconv.ParseUint(handle, 10, 64)
	if err != nil {
		os.Exit(2)
	}
	var data windows.WSAData
	if windows.WSAStartup(uint32(0x0202), &data) != nil {
		os.Exit(2)
	}
	if relisten && windows.Listen(windows.Handle(h), 8) != nil {
		os.Exit(2)
	}
	os.Stdout.WriteString("serving\n")
	var held []uintptr
	for {
		c, _, _ := procAccept.Call(uintptr(h), 0, 0)
		if c == uintptr(windows.InvalidHandle) {
			os.Exit(0)
		}
		held = append(held, c)
	}
}

// startWithInheritedListener creates, binds and listens on an AF_UNIX socket
// that is not inheritable, marks that one handle inheritable, starts the
// helper with it as the only handle beside its standard ones and closes this
// process's copy (ruling 47's addendum, point 1).
func startWithInheritedListener(t *testing.T, path string, relisten bool) *exec.Cmd {
	t.Helper()
	var data windows.WSAData
	if err := windows.WSAStartup(uint32(0x0202), &data); err != nil {
		t.Fatal(err)
	}
	s, err := windows.WSASocket(windows.AF_UNIX, windows.SOCK_STREAM, 0, nil, 0, windows.WSA_FLAG_NO_HANDLE_INHERIT)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer windows.Closesocket(s)
	if err := windows.Bind(s, &windows.SockaddrUnix{Name: path}); err != nil {
		t.Fatalf("bind %s: %v", path, err)
	}
	if err := windows.Listen(s, 8); err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := windows.SetHandleInformation(s, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestInheritedServerHelperProcess$")
	child.Env = append(os.Environ(), fmt.Sprintf("%s=%d", inheritedServerEnv, uintptr(s)))
	if relisten {
		child.Env = append(child.Env, relistenEnv+"=1")
	}
	child.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(s)}}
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
