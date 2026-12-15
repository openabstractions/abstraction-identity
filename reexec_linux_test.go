//go:build linux

package identity

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// build is the test binary's bytes with a tail naming the build, and its
// SHA-256.
func build(t *testing.T, tag string) ([]byte, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte("\x00oa-identity-build:"+tag)...)
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:])
}

// install puts data at path in one rename, as an update replaces a program.
func install(t *testing.T, path string, data []byte) {
	t.Helper()
	staged := path + ".new"
	if err := os.WriteFile(staged, data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, path); err != nil {
		t.Fatal(err)
	}
}

// rerunner is a re-running client child and the listener it dials.
type rerunner struct {
	network string
	accept  func() net.Conn
	stdin   io.WriteCloser
	out     *bufio.Reader
}

func startRerunner(t *testing.T, program, network string) *rerunner {
	t.Helper()
	r := &rerunner{network: network}
	var address string
	switch network {
	case "unix":
		l, path := listenUnix(t)
		address = path
		r.accept = func() net.Conn {
			c, err := l.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return c
		}
	default:
		l := listenLoopback(t)
		address = l.Addr().String()
		r.accept = func() net.Conn {
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return c
		}
	}
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), reexecNetEnv+"="+network, reexecAddrEnv+"="+address, reexecPathEnv+"="+program)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	r.stdin, r.out = stdin, bufio.NewReader(out)
	return r
}

// next accepts the child's next connection and waits for its report.
func (r *rerunner) next(t *testing.T, want string) (net.Conn, time.Time) {
	t.Helper()
	var c net.Conn
	if want == "dialed" {
		c = r.accept()
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now()
	line, err := r.out.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != want {
		t.Fatalf("the child reported %q %v, want %q", line, err, want)
	}
	return c, at
}

func (r *rerunner) send(t *testing.T, command string) {
	t.Helper()
	if _, err := io.WriteString(r.stdin, command+"\n"); err != nil {
		t.Fatal(err)
	}
}

func (r *rerunner) bind(t *testing.T, c net.Conn, at time.Time) (*Binding, error) {
	t.Helper()
	opts := &Options{ConnectedAt: at, SkipCodeSignature: true}
	if r.network == "unix" {
		b, err := BindConn(c, opts)
		if errors.Is(err, ErrNoBinding) && ConnectionBindingSupported() != nil {
			t.Skip("this kernel cannot bind a Unix socket peer")
		}
		return b, err
	}
	return BindLoopback(c, opts)
}

func mustBind(t *testing.T, r *rerunner, c net.Conn, at time.Time) *Binding {
	t.Helper()
	b, err := r.bind(t, c, at)
	if err != nil {
		t.Fatalf("binding the child: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func programFolder(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// A process's image digest is the file it runs now: a process that runs
// the program at its path again, after another file was put there, carries
// that file's digest, over loopback and over a Unix socket.
func TestLinuxImageDigestIsTheFileTheProcessRunsNow(t *testing.T) {
	for _, network := range []string{"tcp4", "unix"} {
		t.Run(network, func(t *testing.T) {
			program := filepath.Join(programFolder(t), "client")
			first, firstSum := build(t, "1")
			second, secondSum := build(t, "2")
			install(t, program, first)
			r := startRerunner(t, program, network)
			c, at := r.next(t, "dialed")
			if digest, _, ok := mustBind(t, r, c, at).Captured().ImageDigest(); !ok || digest != firstSum {
				t.Fatalf("the first image: %q %v, want %q", digest, ok, firstSum)
			}
			install(t, program, second)
			r.send(t, "exec")
			c, at = r.next(t, "dialed")
			if digest, _, ok := mustBind(t, r, c, at).Captured().ImageDigest(); !ok || digest != secondSum {
				t.Fatalf("the process running the second image: %q %v, want %q", digest, ok, secondSum)
			}
		})
	}
}

// A loopback caller first recorded running its program at one path, and
// running it at another now, is not bound.
func TestLinuxLoopbackRefusesAProcessFirstRecordedAtAnotherPath(t *testing.T) {
	dir := programFolder(t)
	program := filepath.Join(dir, "client")
	data, _ := build(t, "1")
	install(t, program, data)
	r := startRerunner(t, program, "tcp4")
	c, at := r.next(t, "dialed")
	mustBind(t, r, c, at)
	if err := os.Rename(program, filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	r.send(t, "dial")
	c, at = r.next(t, "dialed")
	if b, err := r.bind(t, c, at); !errors.Is(err, ErrNoBinding) {
		if b != nil {
			b.Close()
		}
		t.Fatalf("a process first recorded at another path: %v, want ErrNoBinding", err)
	}
}

// A loopback binding whose process runs another file at the same path, its
// connection still open, answers ErrPeerMoved.
func TestLinuxLoopbackRecheckRefusesAnotherFileAtThePath(t *testing.T) {
	program := filepath.Join(programFolder(t), "client")
	first, _ := build(t, "1")
	second, _ := build(t, "2")
	install(t, program, first)
	r := startRerunner(t, program, "tcp4")
	c, at := r.next(t, "dialed")
	b := mustBind(t, r, c, at)
	if _, err := b.Peer(); err != nil {
		t.Fatalf("the bound process before it ran another file: %v", err)
	}
	install(t, program, second)
	r.send(t, "exec-keep")
	r.next(t, "held")
	if _, err := b.Peer(); !errors.Is(err, ErrPeerMoved) {
		t.Fatalf("the process running another file at its path: %v, want ErrPeerMoved", err)
	}
}
