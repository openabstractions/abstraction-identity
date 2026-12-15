// Command partsecho is a disposable cross-language test fixture for requests
// in parts (ipc CONTRACT.md IPC-S13): a session listener, which serves
// channels, whose handler reads each request whole and answers its length and
// SHA-256 as "<length> <hex>". With --no-parts the channel's opening answer
// lacks capability_continued, as a 0.9.0 receiver's does.
//
// It prints "ready" once listening. A request whose first byte is 'h' is held:
// the handler takes its first part, prints "held" and reads on only after the
// line "resume" arrives on standard input. It then prints "cancelled" when
// the rest does not arrive, or "whole" when it does. A request whose first
// byte is 'e' is answered "early" after its first part, and the handler reads
// nothing more. When standard input closes, it prints how many connections it
// accepted and exits.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"sync"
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

// resumes opens once per "resume" line for the held handlers.
type resumes struct {
	mu   sync.Mutex
	next chan struct{}
}

func (r *resumes) wait() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.next
}

func (r *resumes) open() {
	r.mu.Lock()
	defer r.mu.Unlock()
	close(r.next)
	r.next = make(chan struct{})
}

var out sync.Mutex

func say(line string) {
	out.Lock()
	defer out.Unlock()
	fmt.Println(line)
}

func handle(k *listen.FramedCall, resumed *resumes) {
	r := k.Request()
	h := sha256.New()
	first := make([]byte, listen.DefaultMaxFrame)
	n, err := io.ReadFull(r, first)
	if err == io.ErrUnexpectedEOF {
		err = nil
	}
	if err != nil && err != io.EOF {
		return
	}
	if n > 0 && first[0] == 'e' {
		//unchecked: a failed reply is the client's to report
		k.Reply([]byte("early"))
		return
	}
	h.Write(first[:n])
	total := int64(n)
	if n > 0 && first[0] == 'h' {
		gate := resumed.wait()
		say("held")
		<-gate
	}
	rest, err := io.Copy(h, r)
	total += rest
	if n > 0 && first[0] == 'h' {
		if err != nil {
			say("cancelled")
			return
		}
		say("whole")
	}
	if err != nil {
		return
	}
	//unchecked: a failed reply is the client's to report
	k.Reply(fmt.Appendf(nil, "%d %x", total, h.Sum(nil)))
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 || (len(os.Args) == 3 && os.Args[2] != "--no-parts") {
		fmt.Fprintln(os.Stderr, "usage: partsecho <endpoint> [--no-parts]")
		os.Exit(2)
	}
	parts := len(os.Args) == 2
	inner, err := listen.Listen(listen.Endpoint(os.Args[1]))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	physical := &counting{Listener: inner}
	l := listen.Sessions(physical, listen.SessionOptions{ContinuedRequests: parts})
	need := identity.Need{User: identity.ProofKernel, Process: identity.ProofPID, Path: identity.ProofPID}
	resumed := &resumes{next: make(chan struct{})}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				k, err := listen.ReceiveFramedContinued(context.Background(), conn, need, listen.DefaultMaxFrame)
				if err != nil {
					return
				}
				defer k.Close()
				handle(k, resumed)
			}()
		}
	}()
	say("ready")
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		if lines.Text() == "resume" {
			resumed.open()
		}
	}
	// The process exit ends every channel; the count is printed first.
	say(fmt.Sprint(physical.accepted.Load()))
}
