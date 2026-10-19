package peerclose

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// watchedPair is a watched Windows AF_UNIX client and its accepted server end.
func watchedPair(t *testing.T) (*peerCloseConn, net.Conn) {
	t.Helper()
	path := filepath.Join(shortSocketDir(t), "pair.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Accept()
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	w, ok := Watch(c).(*peerCloseConn)
	if !ok {
		c.Close()
		t.Fatal("an AF_UNIX connection was not watched")
	}
	t.Cleanup(func() { w.Close() })
	return w, s
}

// shortSocketDir is a short private folder for a socket path.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "oa-pc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// The wrapper returns the socket's own RawConn.
func TestWatchKeepsSyscallConn(t *testing.T) {
	c, _ := watchedPair(t)
	raw, err := c.SyscallConn()
	if err != nil || raw != c.raw {
		t.Fatalf("SyscallConn returned %v, %v", raw, err)
	}
}

// Other connection types come back unchanged.
func TestWatchReturnsOtherTypes(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if Watch(a) != a {
		t.Fatal("a pipe was wrapped")
	}
}

// Over 10,000 connections, a peer that reads a request and closes without
// answering ends the waiting read with io.EOF, long before its deadline.
func TestWatchSees10000Closes(t *testing.T) {
	const runs = 10000
	path := filepath.Join(shortSocketDir(t), "close.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			s, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer s.Close()
				s.SetDeadline(time.Now().Add(time.Minute))
				io.ReadFull(s, make([]byte, 7))
			}()
		}
	}()
	missed, other := 0, 0
	for i := 0; i < runs; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		w := Watch(c)
		w.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := w.Write([]byte("request")); err != nil {
			other++
		} else if _, err := w.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			missed++
		} else if err != io.EOF {
			other++
		}
		w.Close()
	}
	if missed != 0 || other != 0 {
		t.Fatalf("of %d closes, %d were missed and %d ended otherwise", runs, missed, other)
	}
}

// Bytes the peer sent before closing are read, then the close is io.EOF.
func TestPeerCloseConnReadsBytesThenEOF(t *testing.T) {
	c, s := watchedPair(t)
	if _, err := s.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "abc" {
		t.Fatalf("read %q, %v", got, err)
	}
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("a read after the close returned %d, %v", n, err)
	}
}

// A waiting read ends at a deadline set while it waits, and at Close.
func TestPeerCloseConnWaitEndsAtDeadlineAndClose(t *testing.T) {
	c, _ := watchedPair(t)
	done := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a read past its deadline returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a new deadline did not end the waiting read")
	}
	c.SetReadDeadline(time.Time{})
	go func() {
		_, err := c.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("a read ended by Close returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not end the waiting read")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
}
