// Command requestsize is a disposable cross-language test fixture: two session
// listeners, one that states a 64 MiB request size and one that states none.
// With a command it runs that command with both endpoints appended and exits
// with its status. Without one it prints both endpoints as a JSON array and
// serves until its standard input closes.
//
// The first byte of a request selects the answer: 'h' holds all but 2 MiB of
// the caller's share of large requests, 'f' frees it, 'c' answers how many
// connections and requests the listener has taken, 'r' answers 4 MiB, 'x'
// compares the request with the pattern every client sends and answers whether
// it arrived byte-equal, 'w' weighs the request as much as 'h' holds, 'W'
// weighs it over the caller's whole share, 't' answers the first 16 bytes, and any other request
// is echoed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
)

const (
	mib         = 1 << 20
	held        = 126 * mib
	largeAnswer = 4 * mib
)

type server struct {
	listen.Listener
	table       *listen.RequestTable
	connections atomic.Int64
	requests    atomic.Int64
	mu          sync.Mutex
	release     func()
}

func (s *server) Accept() (listen.Conn, error) {
	conn, err := s.Listener.Accept()
	if err == nil {
		s.connections.Add(1)
	}
	return conn, err
}

func (s *server) answer(call *listen.FramedCall) ([]byte, error) {
	requests := s.requests.Add(1)
	if len(call.Frame) == 0 {
		return nil, nil
	}
	switch call.Frame[0] {
	case 'h':
		peer, err := call.Peer()
		if err != nil {
			return nil, err
		}
		release, err := s.table.Take(listen.CallerOf(peer), held)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.release = release
		return []byte("held"), nil
	case 'f':
		s.mu.Lock()
		defer s.mu.Unlock()
		s.release()
		return []byte("freed"), nil
	case 'c':
		return fmt.Appendf(nil, "%d %d", s.connections.Load(), requests), nil
	case 'w':
		return nil, call.Weigh(held)
	case 'W':
		return nil, call.Weigh(2 * held)
	case 't':
		return call.Frame[:min(len(call.Frame), 16)], nil
	case 'x':
		return []byte(compare(call.Frame)), nil
	case 'r':
		return bytes.Repeat([]byte{0, 1, 255, 10}, largeAnswer/4), nil
	}
	return call.Frame, nil
}

func compare(frame []byte) string {
	for i := 1; i < len(frame); i++ {
		if frame[i] != byte(i*31+i>>12) {
			return fmt.Sprintf("differs at %d", i)
		}
	}
	return fmt.Sprintf("equal %d", len(frame))
}

func serve(endpoint string, max uint32) error {
	inner, err := listen.Listen(listen.Endpoint(endpoint))
	if err != nil {
		return err
	}
	s := &server{Listener: inner, table: listen.NewRequestTable()}
	l := listen.Sessions(s, listen.SessionOptions{Capabilities: listen.CapabilityTimeout, MaxRequest: max, Requests: s.table})
	need := identity.Need{User: identity.ProofKernel, Process: identity.ProofPID, Path: identity.ProofPID}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				// The limit bounds the answer, and a request no size was stated for.
				call, err := listen.ReceiveFramed(context.Background(), conn, need, 8*mib)
				if err != nil {
					return
				}
				defer call.Close()
				reply, err := s.answer(call)
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					return
				}
				//unchecked: a failed answer is the client's to report
				call.Reply(reply)
			}()
		}
	}()
	return nil
}

func run() error {
	base := fmt.Sprintf(`\\.\pipe\oa-request-size-%d-`, os.Getpid())
	if runtime.GOOS != "windows" {
		// The caller built this program in a folder it removes.
		program, err := os.Executable()
		if err != nil {
			return err
		}
		base = filepath.Join(filepath.Dir(program), fmt.Sprintf("s%d-", os.Getpid()))
	}
	stated, unstated := base+"stated", base+"unstated"
	if err := serve(stated, listen.MaxRequestFrame); err != nil {
		return err
	}
	if err := serve(unstated, 0); err != nil {
		return err
	}
	if len(os.Args) > 1 {
		client := exec.Command(os.Args[1], append(os.Args[2:], stated, unstated)...)
		client.Stdout, client.Stderr = os.Stdout, os.Stderr
		return client.Run()
	}
	if err := json.NewEncoder(os.Stdout).Encode([]string{stated, unstated}); err != nil {
		return err
	}
	_, err := io.Copy(io.Discard, os.Stdin)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
