// Command channelecho is a disposable cross-language test fixture: an echo
// service on a session listener, which serves channels. It prints "ready"
// once listening, serves until its standard input closes, and then prints
// how many connections it accepted.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync/atomic"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
)

type counting struct {
	listen.Listener
	accepted atomic.Int64
}

func (c *counting) Accept() (listen.Conn, error) {
	conn, err := c.Listener.Accept()
	if err == nil {
		c.accepted.Add(1)
	}
	return conn, err
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: channelecho <endpoint>")
		os.Exit(2)
	}
	inner, err := listen.Listen(listen.Endpoint(os.Args[1]))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	physical := &counting{Listener: inner}
	l := listen.Sessions(physical, listen.SessionOptions{})
	need := identity.Need{User: identity.ProofKernel, Process: identity.ProofPID, Path: identity.ProofPID}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				call, err := listen.ReceiveFramed(context.Background(), conn, need, listen.DefaultMaxFrame)
				if err != nil {
					return
				}
				defer call.Close()
				//unchecked: a failed echo is the client's to report
				call.Reply(call.Frame)
			}()
		}
	}()
	fmt.Println("ready")
	//unchecked: any end of standard input stops the fixture
	io.Copy(io.Discard, os.Stdin)
	// The process exit ends every channel; the count is printed first.
	fmt.Println(physical.accepted.Load())
}
