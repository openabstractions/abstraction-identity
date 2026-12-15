//go:build windows

package identity

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// lowIntegrityToken is a primary token of this account lowered to low
// integrity, outside any AppContainer: the sandbox a browser renderer or a
// low-integrity copy of an ordinary program runs in. Lowering a duplicate of
// one's own token needs no privilege.
func lowIntegrityToken(t *testing.T) windows.Token {
	t.Helper()
	var cur windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &cur); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer cur.Close()
	var dup windows.Token
	if err := windows.DuplicateTokenEx(cur, 0, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		t.Fatalf("DuplicateTokenEx: %v", err)
	}
	low, err := windows.StringToSid("S-1-16-4096")
	if err != nil {
		t.Fatal(err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(dup, windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&label)), uint32(unsafe.Sizeof(label))+windows.GetLengthSid(low)); err != nil {
		dup.Close()
		t.Fatalf("SetTokenInformation(TokenIntegrityLevel): %v", err)
	}
	t.Cleanup(func() { dup.Close() })
	return dup
}

// dialAs starts this test binary as a loopback client of l, under token when
// it is not zero, and returns the accepted connection, its accept time and
// the child's pid. The child holds the connection until the test ends.
func dialAs(t *testing.T, l net.Listener, token windows.Token) (net.Conn, time.Time, int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), loopbackDialEnv+"="+l.Addr().String())
	cmd.Stderr = os.Stderr
	if token != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token)}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the dialing child: %v", err)
	}
	t.Cleanup(func() {
		stdin.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "pid ") {
		t.Fatalf("the dialing child reported %q: %v", line, err)
	}
	go io.Copy(io.Discard, stdout)
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, time.Now(), cmd.Process.Pid
}

// Architect ruling 40 (2026-11-24): a copy of an ordinary program started
// below medium integrity, outside an AppContainer, is bound to its user only.
// The bound user records the integrity level; the path stays at the pid rung
// for logs; package and code are withdrawn; and SubjectOf refuses a program
// with ErrLowIntegrity, which is also ErrNotProven, while a user-only need
// still names the account. The same image at medium integrity is bound to its
// program as before.
func TestLowIntegrityLoopbackPeerIsProvenToItsUserOnly(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("an elevated test process starts its copies at high integrity; this test needs a medium-integrity runner")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	program := Need{User: ProofBound, Process: ProofBound, Path: ProofBound}

	conn, at, pid := dialAs(t, l, 0)
	b, err := BindLoopback(conn, &Options{ConnectedAt: at})
	if err != nil {
		t.Fatalf("BindLoopback of the medium-integrity copy: %v", err)
	}
	defer b.Close()
	medium := b.Captured()
	if u, _ := medium.User.Get(); medium.lowIntegrity() || u.Integrity != "medium" {
		t.Fatalf("the medium-integrity copy reads low=%t integrity %q", medium.lowIntegrity(), u.Integrity)
	}
	if p, _ := medium.Process.Get(); p.PID != pid {
		t.Fatalf("bound pid %d, the child is %d", p.PID, pid)
	}
	if s, err := SubjectOf(medium, program); err != nil || s.Program == "" {
		t.Fatalf("the medium-integrity copy lost its program: %+v %v", s, err)
	}
	if _, proof := medium.Code.Get(); proof == ProofNone {
		t.Fatal("the medium-integrity copy carries no code verdict")
	}

	conn, at, pid = dialAs(t, l, lowIntegrityToken(t))
	b, err = BindLoopback(conn, &Options{ConnectedAt: at})
	if err != nil {
		t.Fatalf("BindLoopback of the low-integrity copy: %v", err)
	}
	defer b.Close()
	low := b.Captured()
	u, _ := low.User.Get()
	if !low.lowIntegrity() || u.Integrity != "low" || u.IntegrityRID != 0x1000 || u.Container.Kind != "" {
		t.Fatalf("the low-integrity copy reads low=%t integrity %q rid %#x container %+v", low.lowIntegrity(), u.Integrity, u.IntegrityRID, u.Container)
	}
	if p, _ := low.Process.Get(); p.PID != pid {
		t.Fatalf("bound pid %d, the child is %d", p.PID, pid)
	}
	if _, proof := low.Path.Get(); proof != ProofPID {
		t.Fatalf("the low-integrity copy's path is at %s, want pid", proof)
	}
	if low.Code.Known() || low.Package.Known() {
		t.Fatalf("the low-integrity copy kept code %v or package %v", low.Code, low.Package)
	}
	s, err := SubjectOf(low, program)
	if !errors.Is(err, ErrLowIntegrity) || !errors.Is(err, ErrNotProven) || s != (Subject{}) {
		t.Fatalf("SubjectOf the low-integrity copy: %+v %v", s, err)
	}
	if _, err := SubjectOf(low, Need{User: ProofBound, Code: ProofPID}); !errors.Is(err, ErrLowIntegrity) {
		t.Fatalf("a code need: %v", err)
	}
	if s, err := SubjectOf(low, Need{User: ProofBound}); err != nil || s.Account != u.SID || s.Program != "" {
		t.Fatalf("a user-only need: %+v %v", s, err)
	}
}

// lowIntegrity reads the bound facts (ruling 40 and its addendum): below
// medium, unreadable, or in an AppContainer on Windows, unless the caller is
// an OA box this process admitted for the runtime's box record or carries
// proven package identity.
func TestLowIntegrityReadsTheBoundFacts(t *testing.T) {
	peer := func(platform string, u User) *Peer {
		return &Peer{Platform: platform, User: attr("user", u, ProofBound, ""),
			Package: unknown[string]("package", whyNotPackaged)}
	}
	const admittedBox = "S-1-15-2-978-1-2-3-4-5-6"
	release, err := AdmitServerQueries(admittedBox)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	recorded := peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "low", IntegrityRID: 0x1000, Container: Container{Kind: "appcontainer", ID: admittedBox, Box: "app/0123456789abcdef"}})
	// A packaged app keeps its identity only in its package's own container,
	// running an image from its install folder.
	const calculator = "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe"
	family, _ := PackageFamily(calculator)
	own, err := deriveContainerSID(family)
	if err != nil {
		t.Fatal(err)
	}
	installed := t.TempDir()
	saved := packageInstallPath
	packageInstallPath = func(full string) (string, error) {
		if full != calculator {
			return "", ErrNotProven
		}
		return installed, nil
	}
	t.Cleanup(func() { packageInstallPath = saved })
	packagedPeer := func(container Container, integrity string, rid uint32, image string) *Peer {
		q := peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: integrity, IntegrityRID: rid, Container: container})
		q.Package = attr("package", calculator, ProofSigned, "")
		q.Path = attr("path", image, ProofBound, "")
		return q
	}
	inside := filepath.Join(installed, "CalculatorApp.exe")
	outside := filepath.Join(t.TempDir(), "allowed.exe")
	for _, image := range []string{inside, outside} {
		if err := os.WriteFile(image, []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ownContainer := Container{Kind: "appcontainer", ID: own}
	packaged := packagedPeer(ownContainer, "low", 0x1000, inside)
	foreignImage := packagedPeer(ownContainer, "low", 0x1000, outside)
	otherContainer := packagedPeer(Container{Kind: "appcontainer", ID: "S-1-15-2-1"}, "low", 0x1000, inside)
	lowPackaged := packagedPeer(Container{}, "low", 0x1000, inside)
	unknownInContainer := peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Container: Container{Kind: "appcontainer", ID: "S-1-15-2-1"}})
	for _, c := range []struct {
		name string
		p    *Peer
		want bool
	}{
		{"low", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "low", IntegrityRID: 0x1000}), true},
		{"untrusted", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "untrusted"}), true},
		{"unreadable", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "unknown"}), true},
		{"medium plus", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "medium", IntegrityRID: 0x2100}), false},
		{"high", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "high", IntegrityRID: 0x3000}), false},
		{"appcontainer", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "low", IntegrityRID: 0x1000, Container: Container{Kind: "appcontainer", ID: "S-1-15-2-1"}}), true},
		{"appcontainer above low", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "medium", IntegrityRID: 0x2000, Container: Container{Kind: "appcontainer", ID: "S-1-15-2-1"}}), true},
		{"unrecorded box", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "low", IntegrityRID: 0x1000, Container: Container{Kind: "appcontainer", ID: "S-1-15-2-978-1-2-3-4-5-7", Box: "app/0123456789abcdef"}}), true},
		{"recorded box", recorded, false},
		{"recorded SID without a box name", peer("windows", User{Kind: "windows", SID: "S-1-5-21-1", Integrity: "low", IntegrityRID: 0x1000, Container: Container{Kind: "appcontainer", ID: admittedBox}}), true},
		{"packaged app in its own container", packaged, false},
		{"packaged process running an image outside its package", foreignImage, true},
		{"packaged process in another container", otherContainer, true},
		{"low packaged process outside a container", lowPackaged, true},
		{"container with no recorded level", unknownInContainer, true},
		{"linux", peer("linux", User{Kind: "posix", UID: 1000}), false},
		{"nil", nil, false},
	} {
		if got := c.p.lowIntegrity(); got != c.want {
			t.Errorf("%s: LowIntegrity %t, want %t", c.name, got, c.want)
		}
	}
}
