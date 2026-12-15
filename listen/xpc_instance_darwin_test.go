//go:build darwin && cgo

package listen

import (
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// TestXPCPinnedServerFixture is the launchd job of TestXPCPinnedServerInstance:
// an XPC framed server that writes its own process instance and answers each
// frame with the number of frames it has received. It does nothing when run
// directly.

// instancePollInterval paces the wait for the server's instance file, which
// no OS signal reports; the server writes it within tens of milliseconds.
const instancePollInterval = 20 * time.Millisecond

func TestXPCPinnedServerFixture(t *testing.T) {
	dir, service := os.Getenv("OA_LISTEN_PIN_DIR"), os.Getenv("OA_LISTEN_PIN_SERVICE")
	if dir == "" {
		return
	}
	if !strings.HasPrefix(dir, "/private/tmp/oa-listen-pin.") || !strings.HasPrefix(service, "com.openabstractions.test.listenpin.") {
		t.Fatal("invalid fixture namespace")
	}
	need := identity.Need{User: identity.ProofKernel, Process: identity.ProofKernel}
	l, err := ListenFramed("xpc:"+service, need)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	self, err := identity.SelfProcess()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "self"), []byte(fmt.Sprintf("%d %d", self.PID, self.Generation)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var frames atomic.Int64
	for ctx.Err() == nil {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			call, err := ReceiveFramed(ctx, conn, need, 1<<16)
			if err != nil {
				return
			}
			defer call.Close()
			call.Reply([]byte(strconv.FormatInt(frames.Add(1), 10)))
		}()
	}
}

// TestXPCPinnedServerInstance: an XPC client pinned to the serving process's
// SelfProcess completes a call, and the same client pinned to a pidversion
// one higher is refused with ErrServerUntrusted before the server receives a
// frame (ID-M8).
func TestXPCPinnedServerInstance(t *testing.T) {
	skipUnsignedXPC(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/private/tmp", "oa-listen-pin.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	label := fmt.Sprintf("com.openabstractions.test.listenpin.%d", os.Getpid())
	target := "gui/" + strconv.Itoa(os.Getuid()) + "/" + label
	launchctl := func(args ...string) ([]byte, error) {
		return exec.Command("/bin/launchctl", args...).CombinedOutput()
	}
	escape := html.EscapeString
	log := filepath.Join(dir, "server.log")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string><string>-test.run=^TestXPCPinnedServerFixture$</string><string>-test.timeout=25s</string></array><key>EnvironmentVariables</key><dict><key>OA_LISTEN_PIN_DIR</key><string>%s</string><key>OA_LISTEN_PIN_SERVICE</key><string>%s</string><key>TMPDIR</key><string>%s</string></dict><key>MachServices</key><dict><key>%s</key><true/></dict><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>%s</string><key>StandardErrorPath</key><string>%s</string></dict></plist>`,
		escape(label), escape(exe), escape(dir), escape(label), escape(os.Getenv("TMPDIR")), escape(label), escape(log), escape(log))
	path := filepath.Join(dir, "server.plist")
	if err := os.WriteFile(path, []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { launchctl("bootout", target) })
	if out, err := launchctl("bootstrap", "gui/"+strconv.Itoa(os.Getuid()), path); err != nil {
		t.Fatalf("bootstrap: %v %s", err, out)
	}
	var server identity.Process
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "self")); err == nil {
			if _, err := fmt.Sscanf(string(b), "%d %d", &server.PID, &server.Generation); err != nil {
				t.Fatalf("server instance %q: %v", b, err)
			}
			break
		}
		select {
		case <-t.Context().Done():
			out, _ := os.ReadFile(log)
			t.Fatalf("the server wrote no instance:\n%s", out)
		case <-time.After(instancePollInterval):
		}
	}
	if server.Generation == 0 {
		t.Fatal("the server read no pidversion of its own")
	}
	call := func(pinned identity.Process) ([]byte, error) {
		client := FrameClient{Endpoint: "xpc:" + label, Server: &ServerExpectation{Principal: identity.User{Kind: "posix", UID: os.Getuid()}, Program: exe, Process: &pinned}}
		return client.WithContext(t.Context()).ExchangeFrame([]byte("frame"))
	}
	if reply, err := call(server); err != nil || string(reply) != "1" {
		t.Fatalf("pinned to the serving instance: %q, %v", reply, err)
	}
	higher := server
	higher.Generation++
	if reply, err := call(higher); !errors.Is(err, ErrServerUntrusted) {
		t.Fatalf("pinned to a pidversion one higher: %q, %v", reply, err)
	}
	if reply, err := call(server); err != nil || string(reply) != "2" {
		t.Fatalf("the refused client reached the server: reply %q, %v", reply, err)
	}
}
