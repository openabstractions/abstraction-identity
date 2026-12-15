//go:build windows || linux || darwin

package identity

// The client half of the loopback tests, run as a child of the test binary.
//
// loopbackPassEnv selects the passing client: it dials the address, reports
// its pid, waits for one line on stdin, starts a holder child that inherits the
// connected socket, reports the holder's pid and exits. The holder keeps the
// socket open until it is killed. After that the connection is still
// established, and the process that opened it is gone. With loopbackHalfEnv
// set the holder half-closes the socket it inherited, reports "half-closed",
// and can still read a reply.
//
// loopbackCloseEnv selects the honest closing client, which runs the commands
// it reads from stdin. loopbackServerEnv set to "pass" makes the listening
// child hand its first accepted socket to a holder the same way.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"
)

const (
	loopbackPassEnv   = "IDENTITY_TEST_LOOPBACK_PASS"
	loopbackHoldEnv   = "IDENTITY_TEST_LOOPBACK_HOLD"
	loopbackServerEnv = "IDENTITY_TEST_LOOPBACK_SERVER"
	// loopbackServerNetEnv set to tcp6 makes the server listen on [::1].
	loopbackServerNetEnv = "IDENTITY_TEST_LOOPBACK_SERVER_NET"
	// loopbackDialEnv selects the dialing client: it dials the address,
	// reports its pid and holds the connection until stdin closes.
	loopbackDialEnv = "IDENTITY_TEST_LOOPBACK_DIAL"
	// loopbackHalfEnv set on the passer makes its holder half-close the
	// inherited socket; on the holder it carries the inherited handle.
	loopbackHalfEnv = "IDENTITY_TEST_LOOPBACK_HALF"
	// loopbackCloseEnv selects the closing client: it dials the address,
	// reports its pid and writes one request line. On "hide" from stdin it
	// turns off its own process inspection and reports "hidden"; on "close"
	// it closes the connection and exits; on "exit" it exits and leaves the
	// close to the system; on "half" it half-closes, reads the reply to the
	// end, reports it and exits.
	loopbackCloseEnv = "IDENTITY_TEST_LOOPBACK_CLOSE"
)

func loopbackHelperMain() (bool, int) {
	switch {
	case os.Getenv(loopbackHoldEnv) != "":
		if h := os.Getenv(loopbackHalfEnv); h != "" {
			handle, err := strconv.ParseUint(h, 10, 64)
			if err != nil {
				fmt.Fprintln(os.Stderr, "holder: handle:", err)
				return true, 1
			}
			if err := shutdownInherited(uintptr(handle)); err != nil {
				fmt.Fprintln(os.Stderr, "holder: half-close:", err)
				return true, 1
			}
			fmt.Println("half-closed")
		}
		time.Sleep(60 * time.Second)
		return true, 0
	case os.Getenv(loopbackPassEnv) != "":
		return true, runLoopbackPasser(os.Getenv(loopbackPassEnv))
	case os.Getenv(loopbackServerEnv) != "":
		return true, runLoopbackServer()
	case os.Getenv(loopbackCloseEnv) != "":
		return true, runLoopbackCloser(os.Getenv(loopbackCloseEnv))
	case os.Getenv(loopbackDialEnv) != "":
		c, err := net.Dial("tcp4", os.Getenv(loopbackDialEnv))
		if err != nil {
			fmt.Fprintln(os.Stderr, "dialer: dial:", err)
			return true, 1
		}
		defer c.Close()
		fmt.Printf("pid %d\n", os.Getpid())
		//unchecked: the dialer holds the connection until its parent closes stdin; any read end is that signal
		bufio.NewReader(os.Stdin).ReadString('\n')
		return true, 0
	}
	return false, 0
}

func runLoopbackServer() int {
	network, address := "tcp4", "127.0.0.1:0"
	if os.Getenv(loopbackServerNetEnv) == "tcp6" {
		network, address = "tcp6", "[::1]:0"
	}
	// loopback-scan: judged the network and address are tcp4 127.0.0.1:0 or tcp6 [::1]:0 above
	l, err := net.Listen(network, address)
	if err != nil {
		return 1
	}
	fmt.Printf("server %d %s\n", os.Getpid(), l.Addr())
	gate := bufio.NewReader(os.Stdin)
	for {
		if os.Getenv(loopbackServerEnv) == "gated" {
			if line, err := gate.ReadString('\n'); err != nil || line != "accept\n" {
				return 1
			}
		}
		c, err := l.Accept()
		if err != nil {
			return 1
		}
		fmt.Printf("accepted %s\n", c.RemoteAddr())
		if os.Getenv(loopbackServerEnv) == "pass" {
			// On one line from stdin, hand the accepted socket to a holder
			// child, report its pid and exit.
			if _, err := gate.ReadString('\n'); err != nil {
				return 1
			}
			return passToHolder(c.(*net.TCPConn), false)
		}
		go func() {
			defer c.Close()
			time.Sleep(60 * time.Second)
		}()
	}
}

func runLoopbackPasser(addr string) int {
	// The address is a literal of either family: 127.0.0.1 or [::1].
	c, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "passer: dial:", err)
		return 1
	}
	fmt.Printf("pid %d\n", os.Getpid())
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		fmt.Fprintln(os.Stderr, "passer: no signal:", err)
		return 1
	}
	return passToHolder(c.(*net.TCPConn), os.Getenv(loopbackHalfEnv) != "")
}

// passToHolder starts a holder child that inherits c, reports its pid and
// exits without closing c. With half set the holder half-closes c.
func passToHolder(c *net.TCPConn, half bool) int {
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	holder := exec.Command(exe)
	holder.Env = append(os.Environ(), loopbackPassEnv+"=", loopbackServerEnv+"=", loopbackHoldEnv+"=1", loopbackHalfEnv+"=")
	handle, err := inheritSocket(holder, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "passer: inherit:", err)
		return 1
	}
	if half {
		holder.Env = append(holder.Env, loopbackHalfEnv+"="+strconv.FormatUint(uint64(handle), 10))
		holder.Stdout, holder.Stderr = os.Stdout, os.Stderr
	}
	if err := holder.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "passer: start holder:", err)
		return 1
	}
	fmt.Printf("holder %d\n", holder.Process.Pid)
	// Exit without closing: the holder keeps the connection open.
	os.Exit(0)
	return 0
}

func runLoopbackCloser(addr string) int {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "closer: dial:", err)
		return 1
	}
	fmt.Printf("pid %d\n", os.Getpid())
	if _, err := io.WriteString(c, "request\n"); err != nil {
		fmt.Fprintln(os.Stderr, "closer: write:", err)
		return 1
	}
	commands := bufio.NewReader(os.Stdin)
	how, err := commands.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "closer: no signal:", err)
		return 1
	}
	if how == "hide\n" {
		if err := hideSelf(); err != nil {
			fmt.Fprintln(os.Stderr, "closer: hide:", err)
			return 1
		}
		fmt.Println("hidden")
		if how, err = commands.ReadString('\n'); err != nil {
			fmt.Fprintln(os.Stderr, "closer: no signal:", err)
			return 1
		}
	}
	switch how {
	case "exit\n":
		// The system closes the socket as the process ends.
		os.Exit(0)
	case "half\n":
		// An honest half-close: stop sending, read the whole reply, report it.
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			fmt.Fprintln(os.Stderr, "closer: half-close:", err)
			return 1
		}
		reply, err := io.ReadAll(c)
		if err != nil {
			fmt.Fprintln(os.Stderr, "closer: read reply:", err)
			return 1
		}
		fmt.Printf("reply %q\n", reply)
	}
	if err := c.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "closer: close:", err)
		return 1
	}
	return 0
}
