//go:build darwin && cgo

package identity

import (
	"errors"
	"fmt"
	"html"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// skipUnsignedXPC skips a test whose peer proof needs the runtime,
// library-validation signed test binary scripts/gotest.py runs, or whose
// fixture needs the account's gui launchd domain. A plain `go test` binary,
// as a published repository's CI builds, lacks the signature; a login over
// ssh while no one of this account is signed in at the screen lacks the
// domain.
func skipUnsignedXPC(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot name the test binary: %v", err)
	}
	out, err := exec.Command("/usr/bin/codesign", "-dv", "--verbose=4", exe).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "runtime") || !strings.Contains(string(out), "library-validation") {
		t.Skipf("XPC peer proof needs a runtime,library signed test binary (scripts/gotest.py); this one is not signed that way: %s", out)
	}
	if out, err := exec.Command("/bin/launchctl", "print", "gui/"+strconv.Itoa(os.Getuid())).CombinedOutput(); err != nil {
		t.Skipf("the launchd fixture needs a signed-in screen session of this account: gui domain: %v %s", err, strings.TrimSpace(string(out)))
	}
}

// handoffFixture runs this test binary under launchd with one Mach service,
// in role, and returns what that role wrote as its result. gotest.py signs
// the binary with runtime and library validation (ruling 2026-12-06).
func handoffFixture(t *testing.T, role string, extra map[string]string) string {
	t.Helper()
	return startHandoffFixture(t, role, extra).wait(t)
}

type handoffJob struct{ dir, label, role string }

func startHandoffFixture(t *testing.T, role string, extra map[string]string) handoffJob {
	t.Helper()
	skipUnsignedXPC(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/private/tmp", "oa-handoff.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	label := fmt.Sprintf("com.openabstractions.test.handoff.%d.%s", os.Getpid(), strings.ToLower(role))
	domain := "gui/" + strconv.Itoa(os.Getuid())
	target := domain + "/" + label
	launchctl := func(args ...string) ([]byte, error) {
		ctx, cancel := testContext(t)
		defer cancel()
		return exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	}
	env := map[string]string{"OA_HANDOFF_ROLE": role, "OA_HANDOFF_DIR": dir, "OA_HANDOFF_SERVICE": label, "TMPDIR": os.Getenv("TMPDIR")}
	for key, value := range extra {
		env[key] = value
	}
	escape := html.EscapeString
	var envXML strings.Builder
	for key, value := range env {
		fmt.Fprintf(&envXML, "<key>%s</key><string>%s</string>", escape(key), escape(value))
	}
	log := filepath.Join(dir, "runtime.log")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string><string>-test.run=^TestXPCHandoffFixture$</string><string>-test.timeout=25s</string></array><key>EnvironmentVariables</key><dict>%s</dict><key>MachServices</key><dict><key>%s</key><true/></dict><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>%s</string><key>StandardErrorPath</key><string>%s</string></dict></plist>`,
		escape(label), escape(exe), envXML.String(), escape(label), escape(log), escape(log))
	path := filepath.Join(dir, "runtime.plist")
	if err := os.WriteFile(path, []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { launchctl("bootout", target) })
	if out, err := launchctl("bootstrap", domain, path); err != nil {
		t.Fatalf("bootstrap: %v %s", err, out)
	}
	return handoffJob{dir: dir, label: label, role: role}
}

// stop ends the launchd job and its process.
func (j handoffJob) stop(t *testing.T) {
	t.Helper()
	target := "gui/" + strconv.Itoa(os.Getuid()) + "/" + j.label
	if out, err := exec.Command("/bin/launchctl", "bootout", target).CombinedOutput(); err != nil {
		t.Fatalf("bootout: %v %s", err, out)
	}
}

// stage waits for the fixture to write want as its stage.
func (j handoffJob) stage(t *testing.T, want string) {
	t.Helper()
	until := testDeadline(t)
	for time.Now().Before(until) {
		if b, err := os.ReadFile(filepath.Join(j.dir, "stage")); err == nil && string(b) == want {
			return
		}
		time.Sleep(filePollInterval)
	}
	t.Fatalf("%s fixture never reached stage %q", j.role, want)
}

func (j handoffJob) wait(t *testing.T) string {
	t.Helper()
	result := filepath.Join(j.dir, "result")
	until := testDeadline(t)
	for time.Now().Before(until) {
		if b, err := os.ReadFile(result); err == nil {
			return string(b)
		}
		time.Sleep(filePollInterval)
	}
	data, _ := os.ReadFile(filepath.Join(j.dir, "runtime.log"))
	stage, _ := os.ReadFile(filepath.Join(j.dir, "stage"))
	state, _ := exec.Command("/bin/launchctl", "print", "gui/"+strconv.Itoa(os.Getuid())+"/"+j.label).CombinedOutput()
	t.Fatalf("%s fixture wrote no result after stage %q:\n%s\n%s", j.role, stage, data, state)
	return ""
}

// TestXPCHandoffFixture is the launchd job and its children; it does nothing
// when run directly.
func TestXPCHandoffFixture(t *testing.T) {
	role, dir, service := os.Getenv("OA_HANDOFF_ROLE"), os.Getenv("OA_HANDOFF_DIR"), os.Getenv("OA_HANDOFF_SERVICE")
	if role == "" {
		return
	}
	if !strings.HasPrefix(dir, "/private/tmp/oa-handoff.") || !strings.HasPrefix(service, "com.openabstractions.test.handoff.") {
		t.Fatal("invalid fixture namespace")
	}
	ctx, cancel := testContext(t)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) { os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600) }
	switch role {
	case "devpublisher":
		devPublisherFixture(t, service, dir, write)
	case "provider", "impostor":
		listener, err := OpenXPCHandoffListener(ctx, service, os.Getenv("OA_HANDOFF_ID"), 1<<16)
		if role == "impostor" {
			if err == nil {
				listener.Close()
				os.Exit(3)
			}
			os.Exit(0)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		request, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if err := request.Reply([]byte("real provider")); err != nil {
			t.Fatal(err)
		}
		// The runtime checks the reply against this live process; the
		// parent-exit watch, or the runtime, ends it.
		select {}
	case "quiet":
		// A launched child that ends without handing off.
		os.Exit(0)
	case "hold":
		// The service of TestXPCCallEndsWhenTheServiceStops: it takes one
		// call and never answers it.
		listener, err := OpenXPCListener(service, 1<<16)
		if err != nil {
			write("result", "listen: "+err.Error())
			return
		}
		defer listener.Close()
		request, err := listener.Accept()
		if err != nil {
			write("result", "accept: "+err.Error())
			return
		}
		defer request.Close()
		write("stage", "held")
		select {}
	case "afterexit":
		// The runtime role of TestXPCHandoffAfterTheChildExitsIsRefused.
		listener, err := OpenXPCListener(service, 1<<16)
		if err != nil {
			write("result", "listen: "+err.Error())
			return
		}
		defer listener.Close()
		id := "fedcba9876543210fedcba9876543210"
		if err := ExpectXPCHandoff(id, exe); err != nil {
			write("result", "expect: "+err.Error())
			return
		}
		child := func(role string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestXPCHandoffFixture$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), "OA_HANDOFF_ROLE="+role, "OA_HANDOFF_ID="+id)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			return cmd
		}
		quiet := child("quiet")
		if err := quiet.Start(); err != nil {
			write("result", "start: "+err.Error())
			return
		}
		if err := StartedXPCHandoff(id, Process{PID: quiet.Process.Pid}); err != nil {
			write("result", "started: "+err.Error())
			return
		}
		// The supervisor's order: the child exits, its entry goes, then the
		// child is reaped.
		quiet.Wait()
		ForgetXPCHandoff(id)
		if err := child("impostor").Run(); err != nil {
			write("result", "a handoff after the exit was not refused: "+err.Error())
			return
		}
		write("result", "refused")
	case "unhardened":
		// The runtime role of TestUnhardenedXPCCallerProvesUserOnly.
		listener, err := OpenXPCListener(service, 1<<16)
		if err != nil {
			write("result", "listen: "+err.Error())
			return
		}
		defer listener.Close()
		var answers []string
		for len(answers) < 2 {
			request, err := listener.Accept()
			if err != nil {
				write("result", "accept: "+err.Error())
				return
			}
			binding, err := BindXPCRequest(request)
			if err != nil {
				request.Close()
				write("result", "bind: "+err.Error())
				return
			}
			peer := binding.Captured()
			programErr := binding.Check(Need{Path: ProofBound})
			answer := fmt.Sprintf("%s path=%v user=%v program=%v", request.Frame(), peer.Path.proof, peer.User.proof, programErr == nil)
			answers = append(answers, answer)
			request.Reply([]byte(answer))
			request.Close()
		}
		write("result", strings.Join(answers, "\n"))
	case "caller":
		client, err := OpenXPCClient(ctx, service, os.Getenv("OA_HANDOFF_SERVER"), uint32(os.Getuid()), 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, _, err := client.Call(ctx, []byte(os.Getenv("OA_HANDOFF_NAME")), false); err != nil {
			t.Fatal(err)
		}
	case "runtime":
		// The runtime role of TestXPCHandoffFromAnotherProcessLeavesTheEntry.
		listener, err := OpenXPCListener(service, 1<<16)
		if err != nil {
			write("result", "listen: "+err.Error())
			return
		}
		defer listener.Close()
		write("stage", "listening")
		id := "0123456789abcdef0123456789abcdef"
		if err := ExpectXPCHandoff(id, exe); err != nil {
			write("result", "expect: "+err.Error())
			return
		}
		child := func(role string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestXPCHandoffFixture$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), "OA_HANDOFF_ROLE="+role, "OA_HANDOFF_ID="+id)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			return cmd
		}
		provider := child("provider")
		if err := provider.Start(); err != nil {
			write("result", "start provider: "+err.Error())
			return
		}
		defer func() {
			provider.Process.Kill()
			provider.Wait()
		}()
		if err := StartedXPCHandoff(id, Process{PID: provider.Process.Pid}); err != nil {
			write("result", "started: "+err.Error())
			return
		}
		write("stage", "provider started")
		first, err := OpenXPCHandoffClient(ctx, id, exe, uint32(os.Getuid()), 1<<16)
		if err != nil {
			write("result", "first client: "+err.Error())
			return
		}
		first.Close()
		write("stage", "first client")
		// Another child of this runtime, the same program, hands off under the
		// live id: it is refused, and the entry keeps the real provider.
		if err := child("impostor").Run(); err != nil {
			write("result", "impostor was not refused: "+err.Error())
			return
		}
		write("stage", "impostor refused")
		client, err := OpenXPCHandoffClient(ctx, id, exe, uint32(os.Getuid()), 1<<16)
		if err != nil {
			write("result", "client: "+err.Error())
			return
		}
		defer client.Close()
		reply, _, err := client.Call(ctx, []byte("who"), false)
		if err != nil {
			write("result", "call: "+err.Error())
			return
		}
		write("result", string(reply))
	}
}

// ID-M7: a second process handing off under a live id is refused, and the
// runtime still reaches the real provider.
func TestXPCHandoffFromAnotherProcessLeavesTheEntry(t *testing.T) {
	skipUnsignedXPC(t)
	job := startHandoffFixture(t, "runtime", nil)
	if got := job.wait(t); got != "real provider" {
		data, _ := os.ReadFile(filepath.Join(job.dir, "runtime.log"))
		t.Fatalf("runtime: %s\n%s", got, data)
	}
}

// ID-M6: the same program signed ad hoc without options reaches a Program
// listener with user and process proven by the kernel and no program; its
// twin signed runtime,library proves the program.
func TestUnhardenedXPCCallerProvesUserOnly(t *testing.T) {
	skipUnsignedXPC(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	copies := t.TempDir()
	sign := map[string][]string{"plain": {"--force", "--sign", "-"}, "hardened": {"--force", "--sign", "-", "--options", "runtime,library"}}
	callers := map[string]string{}
	for name, args := range sign {
		path := filepath.Join(copies, name)
		data, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/codesign", append(args, path)...).CombinedOutput(); err != nil {
			t.Fatalf("codesign %s: %v %s", name, err, out)
		}
		callers[name] = path
	}
	job := startHandoffFixture(t, "unhardened", nil)
	for _, name := range []string{"plain", "hardened"} {
		var last error
		// The launchd job may not be listening yet; each attempt is a whole
		// caller run, bounded in count.
		for attempt := 0; attempt < 100; attempt++ {
			cmd := exec.Command(callers[name], "-test.run=^TestXPCHandoffFixture$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), "OA_HANDOFF_ROLE=caller", "OA_HANDOFF_DIR="+job.dir,
				"OA_HANDOFF_SERVICE="+job.label, "OA_HANDOFF_SERVER="+exe, "OA_HANDOFF_NAME="+name)
			out, err := cmd.CombinedOutput()
			if err == nil {
				last = nil
				break
			}
			last = fmt.Errorf("%w: %s", err, out)
			time.Sleep(filePollInterval)
		}
		if last != nil {
			t.Fatalf("%s caller: %v", name, last)
		}
	}
	got := job.wait(t)
	want := strings.Join([]string{
		fmt.Sprintf("plain path=%v user=%v program=false", ProofNone, ProofKernel),
		fmt.Sprintf("hardened path=%v user=%v program=true", ProofBound, ProofKernel),
	}, "\n")
	if got != want {
		t.Fatalf("bindings:\n%s\nwant:\n%s", got, want)
	}
}

// ID-M7: once a launched child has exited and its entry is forgotten, a
// handoff under its id is refused.
func TestXPCHandoffAfterTheChildExitsIsRefused(t *testing.T) {
	if got := handoffFixture(t, "afterexit", nil); got != "refused" {
		t.Fatal(got)
	}
}

// A call pending on a service that stops ends at once, unavailable, well
// before its own deadline.
func TestXPCCallEndsWhenTheServiceStops(t *testing.T) {
	skipUnsignedXPC(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	job := startHandoffFixture(t, "hold", nil)
	ctx, cancel := testContext(t)
	defer cancel()
	var client *XPCClient
	for attempt := 0; ; attempt++ {
		client, err = OpenXPCClient(ctx, job.label, exe, uint32(os.Getuid()), 1<<16)
		if err == nil {
			break
		}
		if attempt == 100 {
			t.Fatal(err)
		}
		time.Sleep(filePollInterval)
	}
	defer client.Close()
	type outcome struct {
		err error
		at  time.Time
	}
	done := make(chan outcome, 1)
	go func() {
		_, _, err := client.Call(ctx, []byte("held"), false)
		done <- outcome{err, time.Now()}
	}()
	job.stage(t, "held")
	stopped := time.Now()
	job.stop(t)
	select {
	case got := <-done:
		if !errors.Is(got.err, net.ErrClosed) {
			t.Fatalf("call ended with %v, want unavailable", got.err)
		}
		if took := got.at.Sub(stopped); took > 5*time.Second {
			t.Fatalf("call ended %v after the service stopped", took)
		}
	case <-time.After(time.Until(testDeadline(t))):
		t.Fatal("the pending call outlived its stopped service")
	}
}
