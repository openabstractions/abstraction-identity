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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// loopbackFamilies runs fn over IPv4 loopback and over ::1.
func loopbackFamilies(t *testing.T, fn func(t *testing.T, l net.Listener)) {
	t.Run("tcp4", func(t *testing.T) { fn(t, listenLoopback(t)) })
	t.Run("tcp6", func(t *testing.T) {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback is unavailable on this machine: %v", err)
		}
		t.Cleanup(func() { l.Close() })
		fn(t, l)
	})
}

// readToEOF reads c until the peer's FIN, failing after the deadline.
func readToEOF(t *testing.T, c net.Conn) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("reading to the client's FIN: %v", err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The hand-off-then-half-close attack: the passer connects and is bound, hands
// the socket to its holder and exits, and the holder half-closes. The client
// end now sits in FIN_WAIT_2 and can still read a reply. The recheck before
// that reply refuses: Windows cannot tell the holder from a client that closed
// and left and answers ErrPeerGone, and Linux finds the holder and answers
// ErrPeerMoved.
func TestBindLoopbackRefusesAHalfClosedPassedSocket(t *testing.T) {
	loopbackFamilies(t, func(t *testing.T, l net.Listener) {
		pass := passSocket(t, l, true)
		// The FIN has arrived; the server has read the whole request.
		readToEOF(t, pass.conn)
		want := ErrPeerMoved
		if runtime.GOOS == "windows" {
			want = ErrPeerGone
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			_, err := pass.b.Peer()
			if errors.Is(err, want) {
				t.Logf("the recheck refuses: %v", err)
				break
			}
			if err != nil && !errors.Is(err, want) {
				t.Fatalf("the half-closed passed socket answered %v; want %v", err, want)
			}
			if time.Now().After(deadline) {
				t.Fatalf("the binding still answers for the passer after its holder pid %d half-closed the socket: %v", pass.holder, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if retained, err := pass.b.RetainProcess(); err == nil {
			retained.Close()
			t.Fatal("RetainProcess pinned the passer through a half-closed passed socket")
		}
	})
}

// The same attack in the dialed direction: the caller dials a listening child
// and binds it with BindLoopbackServer, sends its request and half-closes. The
// child's end now sits in CLOSE_WAIT and can still send a reply. The child
// hands its accepted socket to a holder and exits, and the recheck before the
// caller trusts a reply refuses.
func TestBindLoopbackServerRefusesAHalfClosedPassedServerSocket(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			if network == "tcp6" {
				l, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Skipf("IPv6 loopback is unavailable on this machine: %v", err)
				}
				l.Close()
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			child := exec.Command(exe)
			child.Env = append(os.Environ(), loopbackServerEnv+"=pass", loopbackServerNetEnv+"="+network)
			child.Stderr = os.Stderr
			stdin, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { child.Process.Kill(); child.Wait() })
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
			if p, err := b.Peer(); err != nil {
				t.Fatalf("the listening child was refused before passing: %v", err)
			} else if process, _ := p.Process.Get(); process.PID != pid {
				t.Fatalf("bound pid %d; the listening child is pid %d", process.PID, pid)
			}
			if _, err := io.WriteString(conn, "request\n"); err != nil {
				t.Fatal(err)
			}
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(stdin, "go\n"); err != nil {
				t.Fatal(err)
			}
			line, _ = lines.ReadString('\n')
			holder, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(line), "holder "))
			if err != nil {
				t.Fatalf("child reported %q", line)
			}
			t.Cleanup(func() {
				if p, err := os.FindProcess(holder); err == nil {
					p.Kill()
					p.Release()
				}
			})
			if err := child.Wait(); err != nil {
				t.Fatalf("listening child: %v", err)
			}
			want := ErrPeerMoved
			if runtime.GOOS == "windows" {
				want = ErrPeerGone
			}
			deadline := time.Now().Add(10 * time.Second)
			for {
				_, err := b.Peer()
				if errors.Is(err, want) {
					t.Logf("the recheck refuses: %v", err)
					break
				}
				if err != nil {
					t.Fatalf("the half-closed passed server socket answered %v; want %v", err, want)
				}
				if time.Now().After(deadline) {
					t.Fatalf("the binding still answers for the listening child after its holder pid %d took the half-closed socket", holder)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// closerClient is an honest client that dialed l, was bound, and wrote one
// request line.
type closerClient struct {
	cmd   *exec.Cmd
	stdin io.Writer
	lines *bufio.Reader
	conn  net.Conn
	b     *Binding
}

func startCloser(t *testing.T, l net.Listener) closerClient {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), loopbackCloseEnv+"="+l.Addr().String())
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	lines := bufio.NewReader(stdout)
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	b, err := BindLoopback(conn, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
	if err != nil {
		t.Fatalf("binding the honest client: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	if line, _ := lines.ReadString('\n'); line != "pid "+strconv.Itoa(cmd.Process.Pid)+"\n" {
		t.Fatalf("closer reported %q; it is pid %d", line, cmd.Process.Pid)
	}
	if p, _ := b.Captured().Process.Get(); p.PID != cmd.Process.Pid {
		t.Fatalf("bound pid %d; the closer is pid %d", p.PID, cmd.Process.Pid)
	}
	request := make([]byte, len("request\n"))
	if _, err := io.ReadFull(conn, request); err != nil {
		t.Fatal(err)
	}
	return closerClient{cmd: cmd, stdin: stdin, lines: lines, conn: conn, b: b}
}

// An honest client keeps working through a half-close and is never reported
// moved when it closes. A client that half-closes is rechecked, answered and
// reads the whole reply. A client that closes and exits, by its own close or
// by the system's at exit, is never ErrPeerMoved or ErrNoBinding, including
// for rechecks that race its close and its reap: Linux answers it as a closed
// connection, and Windows answers ErrPeerGone because its owner table cannot
// tell it from a passed socket. A Linux recheck that lands while the client
// exits answers ErrPeerGone.
func TestBindLoopbackHonestClose(t *testing.T) {
	loopbackFamilies(t, func(t *testing.T, l net.Listener) {
		t.Run("half", func(t *testing.T) {
			c := startCloser(t, l)
			if _, err := io.WriteString(c.stdin, "half\n"); err != nil {
				t.Fatal(err)
			}
			readToEOF(t, c.conn)
			if _, err := c.b.Peer(); err != nil {
				t.Fatalf("an honest client that half-closed was refused: %v", err)
			}
			if _, err := io.WriteString(c.conn, "reply"); err != nil {
				t.Fatal(err)
			}
			if err := c.conn.Close(); err != nil {
				t.Fatal(err)
			}
			if line, _ := c.lines.ReadString('\n'); line != "reply \"reply\"\n" {
				t.Fatalf("the honest client read %q; want the whole reply", line)
			}
			if err := c.cmd.Wait(); err != nil {
				t.Fatalf("closer: %v", err)
			}
		})
		for _, how := range []string{"close", "exit"} {
			t.Run(how, func(t *testing.T) {
				c := startCloser(t, l)
				// Rechecks race the client's close and exit.
				stop := make(chan struct{})
				refused := make(chan error, 1)
				var wg sync.WaitGroup
				for range 4 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for {
							select {
							case <-stop:
								return
							default:
							}
							// A recheck that lands while the client exits answers it
							// gone: Windows from its owner table, Linux from the
							// exit flag of every thread.
							_, err := c.b.Shared().Peer()
							if err == nil || errors.Is(err, ErrPeerGone) && !errors.Is(err, ErrPeerMoved) && !errors.Is(err, ErrNoBinding) {
								continue
							}
							select {
							case refused <- err:
							default:
							}
							return
						}
					}()
				}
				if _, err := io.WriteString(c.stdin, how+"\n"); err != nil {
					t.Fatal(err)
				}
				// The system's close at exit may reset the connection
				// rather than finish it.
				if how == "close" {
					readToEOF(t, c.conn)
				} else if err := c.conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
					t.Fatal(err)
				} else if _, err := io.Copy(io.Discard, c.conn); errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("the client's exit did not end the connection")
				}
				if err := c.cmd.Wait(); err != nil {
					t.Fatalf("closer: %v", err)
				}
				close(stop)
				wg.Wait()
				select {
				case err := <-refused:
					t.Fatalf("a recheck racing the honest client's %s answered %v", how, err)
				default:
				}
				_, err := c.b.Peer()
				if runtime.GOOS == "windows" {
					if err == nil && how == "exit" {
						t.Log("the system reset the connection at exit; no row remains")
						return
					}
					if !errors.Is(err, ErrPeerGone) || errors.Is(err, ErrPeerMoved) || !strings.Contains(err.Error(), "half-closed") {
						t.Fatalf("Windows after the honest client's %s answered %v; want ErrPeerGone naming the half-close", how, err)
					}
					t.Logf("Windows answers: %v", err)
					return
				}
				if err != nil {
					t.Fatalf("Linux after the honest client's %s answered %v; want a closed connection answered normally", how, err)
				}
			})
		}
	})
}
