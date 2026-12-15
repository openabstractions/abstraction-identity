//go:build linux || darwin

package identity

// The re-running client, run as a child of the test binary. It dials
// reexecNetEnv at reexecAddrEnv, reports "dialed" and reads commands from
// stdin: "dial" dials again; "exec" runs the program at reexecPathEnv again
// in this process, which dials anew; "exec-keep" runs it again with its first
// connection kept open, and the new image reports "held" and dials nothing.
// It exits when stdin closes.

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	reexecNetEnv  = "IDENTITY_TEST_REEXEC_NET"
	reexecAddrEnv = "IDENTITY_TEST_REEXEC_ADDR"
	reexecPathEnv = "IDENTITY_TEST_REEXEC_PATH"
	reexecHoldEnv = "IDENTITY_TEST_REEXEC_HOLD"
)

func reexecHelperMain() (bool, int) {
	network := os.Getenv(reexecNetEnv)
	if network == "" {
		return false, 0
	}
	commands := bufio.NewScanner(os.Stdin)
	if os.Getenv(reexecHoldEnv) != "" {
		fmt.Println("held")
		for commands.Scan() {
		}
		return true, 0
	}
	dial := func() (net.Conn, error) {
		c, err := net.Dial(network, os.Getenv(reexecAddrEnv))
		if err != nil {
			return nil, err
		}
		if _, err := c.Write([]byte{1}); err != nil {
			return nil, err
		}
		fmt.Println("dialed")
		return c, nil
	}
	first, err := dial()
	if err != nil {
		fmt.Fprintln(os.Stderr, "reexec: dial:", err)
		return true, 1
	}
	var conns []net.Conn
	var kept *os.File
	for commands.Scan() {
		env := os.Environ()
		switch commands.Text() {
		case "dial":
			c, err := dial()
			if err != nil {
				fmt.Fprintln(os.Stderr, "reexec: dial:", err)
				return true, 1
			}
			conns = append(conns, c)
			continue
		case "exec-keep":
			kept, err = first.(interface{ File() (*os.File, error) }).File()
			if err != nil {
				fmt.Fprintln(os.Stderr, "reexec: file:", err)
				return true, 1
			}
			if _, err := unix.FcntlInt(kept.Fd(), unix.F_SETFD, 0); err != nil {
				fmt.Fprintln(os.Stderr, "reexec: keep:", err)
				return true, 1
			}
			env = append(env, reexecHoldEnv+"="+strconv.Itoa(int(kept.Fd())))
		case "exec":
		default:
			continue
		}
		path := os.Getenv(reexecPathEnv)
		err := syscall.Exec(path, []string{path}, env)
		runtime.KeepAlive(kept)
		fmt.Fprintln(os.Stderr, "reexec: exec:", err)
		return true, 1
	}
	return true, 0
}
