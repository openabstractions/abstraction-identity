//go:build windows || linux

package identity

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func sameExecutable(t *testing.T, got string) bool {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a, errA := filepath.EvalSymlinks(self)
	b, errB := filepath.EvalSymlinks(got)
	if errA != nil || errB != nil {
		return strings.EqualFold(filepath.Clean(self), filepath.Clean(got))
	}
	return strings.EqualFold(a, b)
}

// The listener announcement precedes Accept. The connected descriptor must be
// owned by the child before these tests ask the kernel to prove its holder.
func waitLoopbackAccepted(t *testing.T, lines *bufio.Reader, conn net.Conn) {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		line, err := lines.ReadString('\n')
		if err == nil && line != "accepted "+conn.LocalAddr().String()+"\n" {
			err = fmt.Errorf("child acceptance %q, want connection %s", line, conn.LocalAddr())
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("child did not acknowledge accepting this connection")
	}
}

// An honest peer in this process is bound to this process, at the rung the
// ceiling advertises, and stays bound across rechecks, over IPv4 loopback and
// over ::1.
func TestBindLoopbackNamesTheConnectingProcess(t *testing.T) {
	for _, family := range []struct{ network, address string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(family.network, func(t *testing.T) {
			// loopback-scan: judged the families are tcp4 127.0.0.1:0 and tcp6 [::1]:0
			l, err := net.Listen(family.network, family.address)
			if err != nil {
				if family.network == "tcp6" {
					t.Skipf("IPv6 loopback is unavailable on this machine: %v", err)
				}
				t.Fatal(err)
			}
			defer l.Close()
			client, err := net.Dial(family.network, l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			conn, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			b, err := BindLoopback(conn, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
			if err != nil {
				t.Fatalf("BindLoopback: %v", err)
			}
			defer b.Close()
			for i := 0; i < 3; i++ {
				p, err := b.Peer()
				if err != nil {
					t.Fatalf("an honest peer was refused on check %d: %v", i, err)
				}
				process, _ := p.Process.Get()
				path, _ := p.Path.Get()
				if process.PID != os.Getpid() || !sameExecutable(t, path) {
					t.Fatalf("bound pid %d path %q; this process is pid %d", process.PID, path, os.Getpid())
				}
				if p.Transport != TransportLoopback {
					t.Fatalf("transport %q", p.Transport)
				}
			}
			best := LoopbackCeiling().Best
			if err := b.Check(Need{User: best.User, Process: best.Process, Path: best.Path}); err != nil {
				t.Fatalf("an honest peer failed the ceiling this platform advertises: %v", err)
			}
			t.Logf("rung %s", b.Captured().Rung())
		})
	}
}

// A dialed connection names the child listening at its far end, over IPv4
// loopback and over ::1.
func TestBindLoopbackServerNamesTheListeningChild(t *testing.T) {
	t.Run("tcp4", func(t *testing.T) { namesTheListeningChild(t, "tcp4") })
	t.Run("tcp6", func(t *testing.T) {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback is unavailable on this machine: %v", err)
		}
		l.Close()
		namesTheListeningChild(t, "tcp6")
	})
}

func namesTheListeningChild(t *testing.T, network string) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe)
	child.Env = append(os.Environ(), loopbackServerEnv+"=1", loopbackServerNetEnv+"="+network)
	child.Stderr = os.Stderr
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	lines := bufio.NewReader(stdout)
	line, err := lines.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	var address string
	if _, err := fmt.Sscanf(line, "server %d %s", &pid, &address); err != nil {
		t.Fatalf("child announcement %q: %v", line, err)
	}
	conn, err := net.Dial(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitLoopbackAccepted(t, lines, conn)
	b, err := BindLoopbackServer(conn, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for i := 0; i < 2; i++ {
		peer, err := b.Peer()
		if err != nil {
			t.Fatal(err)
		}
		process, _ := peer.Process.Get()
		if process.PID != pid || process.PID == os.Getpid() {
			t.Fatalf("bound PID %d, want listening child %d rather than dialer %d", process.PID, pid, os.Getpid())
		}
	}
}

// A closed loopback binding answers net.ErrClosed through every method that
// rechecks or queries the platform handle, a second Close returns the first
// result, and Close concurrent with rechecks is race-clean.
func TestBindLoopbackAnswersErrClosedAfterClose(t *testing.T) {
	l := listenLoopback(t)
	client, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b, err := BindLoopback(conn, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
	if err != nil {
		t.Fatalf("BindLoopback: %v", err)
	}
	view := b.Shared()
	if _, err := view.Peer(); err != nil {
		t.Fatalf("Peer before Close: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = view.Peer()
				_, _ = view.Alive()
			}
		}()
	}
	first := b.Close()
	wg.Wait()

	if _, err := b.Peer(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Peer after Close = %v, want net.ErrClosed", err)
	}
	if err := b.Check(Need{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Check after Close = %v, want net.ErrClosed", err)
	}
	if alive, err := b.Alive(); alive || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Alive after Close = %v, %v; want false, net.ErrClosed", alive, err)
	}
	if _, err := view.Peer(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("shared Peer after owner Close = %v, want net.ErrClosed", err)
	}
	if second := b.Close(); second != first {
		t.Fatalf("second Close = %v, want the first result %v", second, first)
	}
}

// A connection that is not TCP names no loopback peer.
func TestBindLoopbackRefusesAnUnsupportedConnection(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := BindLoopback(a, nil); !errors.Is(err, ErrUnsupportedConn) {
		t.Fatalf("a pipe connection: %v", err)
	}
}

// The handle-passing attack: a program connects, the binding names it, and it
// passes the connected socket to another process and exits. The connection is
// still established, and the binding refuses instead of answering for the
// process now holding the socket. The attack runs over IPv4 loopback and over
// ::1.
func TestBindLoopbackRefusesAPassedSocket(t *testing.T) {
	t.Run("tcp4", func(t *testing.T) { refusesAPassedSocket(t, listenLoopback(t)) })
	t.Run("tcp6", func(t *testing.T) {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback is unavailable on this machine: %v", err)
		}
		t.Cleanup(func() { l.Close() })
		refusesAPassedSocket(t, l)
	})
}

// passedSocket is a loopback connection bound to the passer that dialed it,
// after the passer handed the socket to its holder child and exited.
type passedSocket struct {
	conn   net.Conn
	b      *Binding
	at     time.Time
	holder int
	lines  *bufio.Reader
}

// passSocket runs the handle-passing attack against l up to the passer's
// exit. With half set the holder half-closes the socket it inherited.
func passSocket(t *testing.T, l net.Listener, half bool) passedSocket {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	passer := exec.Command(exe)
	passer.Env = append(os.Environ(), loopbackPassEnv+"="+l.Addr().String())
	if half {
		passer.Env = append(passer.Env, loopbackHalfEnv+"=1")
	}
	passer.Stderr = os.Stderr
	stdin, err := passer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := passer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := passer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { passer.Process.Kill(); passer.Wait() })
	lines := bufio.NewReader(stdout)
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	at := time.Now()
	b, err := BindLoopback(conn, &Options{ConnectedAt: at, SkipCodeSignature: true})
	if err != nil {
		t.Fatalf("BindLoopback before the pass: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	bound, _ := b.Captured().Process.Get()
	if line, _ := lines.ReadString('\n'); strings.TrimSpace(line) != "pid "+strconv.Itoa(passer.Process.Pid) || bound.PID != passer.Process.Pid {
		t.Fatalf("bound pid %d; the passer reported %q and is pid %d", bound.PID, line, passer.Process.Pid)
	}
	if _, err := b.Peer(); err != nil {
		t.Fatalf("the passer was refused before passing: %v", err)
	}
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	line, _ := lines.ReadString('\n')
	holder, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(line), "holder "))
	if err != nil {
		t.Fatalf("passer reported %q", line)
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(holder); err == nil {
			p.Kill()
			p.Release()
		}
	})
	if half {
		// The holder shares the passer's stdout, which Wait closes.
		if line, err := lines.ReadString('\n'); err != nil || line != "half-closed\n" {
			t.Fatalf("holder pid %d reported %q, %v; want half-closed", holder, line, err)
		}
	}
	if err := passer.Wait(); err != nil {
		t.Fatalf("passer: %v", err)
	}
	return passedSocket{conn: conn, b: b, at: at, holder: holder, lines: lines}
}

func refusesAPassedSocket(t *testing.T, l net.Listener) {
	pass := passSocket(t, l, false)
	conn, b, at, holder := pass.conn, pass.b, pass.at, pass.holder
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := b.Peer()
		if errors.Is(err, ErrPeerMoved) {
			t.Logf("the binding refuses: %v", err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the binding still answers after the socket was passed to pid %d: %v", holder, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A fresh binding never answers for the passer. Windows reads the creator
	// from the owner table and refuses it; Linux finds the one process that
	// holds the socket now, which is the holder, never the program that
	// connected.
	fresh, err := BindLoopback(conn, &Options{ConnectedAt: at, SkipCodeSignature: true})
	if runtime.GOOS == "windows" {
		if !errors.Is(err, ErrPeerMoved) {
			t.Fatalf("a fresh binding of the passed socket: %v", err)
		}
		t.Logf("a fresh binding refuses: %v", err)
		return
	}
	if err != nil {
		t.Fatalf("a fresh binding of the socket its holder alone holds: %v", err)
	}
	defer fresh.Close()
	if now, _ := fresh.Captured().Process.Get(); now.PID != holder {
		t.Fatalf("a fresh binding named pid %d; the socket is held by pid %d alone", now.PID, holder)
	}
	t.Logf("a fresh binding names the holder, pid %d", holder)
}
