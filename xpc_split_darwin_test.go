//go:build darwin && cgo

package identity

import (
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/internal/xpcsplit"
)

// TestXPCSplitFixture is the launchd jobs of TestXPCSessionReplyFromAnotherPid;
// it does nothing when run directly.
func TestXPCSplitFixture(t *testing.T) {
	role, dir, prefix := os.Getenv("OA_SPLIT_ROLE"), os.Getenv("OA_SPLIT_DIR"), os.Getenv("OA_SPLIT_SERVICE")
	if role == "" {
		return
	}
	if !strings.HasPrefix(dir, "/private/tmp/oa-split.") || !strings.HasPrefix(prefix, "com.openabstractions.test.split.") {
		t.Fatal("invalid fixture namespace")
	}
	var err error
	switch role {
	case "session":
		err = xpcsplit.ServeSession(prefix + ".session")
	case "front":
		err = xpcsplit.ServeFront(prefix+".front", prefix+".session")
	}
	if err != nil {
		t.Fatal(err)
	}
	self, err := SelfProcess()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, role), []byte(fmt.Sprintf("%d %d", self.PID, self.Generation)), 0o600)
	<-t.Context().Done()
}

func startSplitJob(t *testing.T, exe, dir, prefix, role string) identity3 {
	t.Helper()
	label := prefix + "." + role
	escape := html.EscapeString
	log := filepath.Join(dir, role+".log")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string><string>-test.run=^TestXPCSplitFixture$</string><string>-test.timeout=25s</string></array><key>EnvironmentVariables</key><dict><key>OA_SPLIT_ROLE</key><string>%s</string><key>OA_SPLIT_DIR</key><string>%s</string><key>OA_SPLIT_SERVICE</key><string>%s</string><key>TMPDIR</key><string>%s</string></dict><key>MachServices</key><dict><key>%s</key><true/></dict><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>%s</string><key>StandardErrorPath</key><string>%s</string></dict></plist>`,
		escape(label), escape(exe), escape(role), escape(dir), escape(prefix), escape(os.Getenv("TMPDIR")), escape(label), escape(log), escape(log))
	path := filepath.Join(dir, role+".plist")
	if err := os.WriteFile(path, []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	t.Cleanup(func() { exec.Command("/bin/launchctl", "bootout", domain+"/"+label).Run() })
	if out, err := exec.Command("/bin/launchctl", "bootstrap", domain, path).CombinedOutput(); err != nil {
		t.Fatalf("bootstrap %s: %v %s", role, err, out)
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, role)); err == nil {
			var p Process
			if _, err := fmt.Sscanf(string(b), "%d %d", &p.PID, &p.Generation); err != nil {
				t.Fatalf("%s instance %q: %v", role, b, err)
			}
			return identity3{label: label, process: p}
		}
		select {
		case <-t.Context().Done():
			out, _ := os.ReadFile(log)
			t.Fatalf("the %s job wrote no instance:\n%s", role, out)
		case <-time.After(filePollInterval):
		}
	}
}

type identity3 struct {
	label   string
	process Process
}

// TestXPCSessionReplyFromAnotherPid: a server whose bootstrap reply comes
// from one process and whose session replies come from another. An
// unconfirmed client completes a call; a client confirmed to the bootstrap
// process's instance refuses the session reply from the other pid (ID-M8).
func TestXPCSessionReplyFromAnotherPid(t *testing.T) {
	skipUnsignedXPC(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/private/tmp", "oa-split.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	prefix := fmt.Sprintf("com.openabstractions.test.split.%d", os.Getpid())
	session := startSplitJob(t, exe, dir, prefix, "session")
	front := startSplitJob(t, exe, dir, prefix, "front")
	if session.process.PID == front.process.PID {
		t.Fatal("the fixture's two jobs share a pid")
	}
	open := func() *XPCClient {
		client, err := OpenXPCClient(t.Context(), front.label, exe, uint32(os.Getuid()), 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		return client
	}
	if reply, _, err := open().Call(t.Context(), []byte("frame"), false); err != nil || string(reply) != "frame" {
		t.Fatalf("unconfirmed call through the split server: %q, %v", reply, err)
	}
	confirmed := open()
	if err := confirmed.ConfirmServerInstance(front.process); err != nil {
		t.Fatalf("the bootstrap came from the front job: %v", err)
	}
	if reply, _, err := confirmed.Call(t.Context(), []byte("frame"), false); err == nil {
		t.Fatalf("a confirmed client accepted a session reply from pid %d: %q", session.process.PID, reply)
	}
}
