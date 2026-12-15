//go:build darwin && cgo

package listen

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// Requests in parts on XPC: each part is one
// message of the call's session, through a launchd job serving the real
// listener, Sessions and ReceiveFramedContinued.

// TestXPCContinuedServerFixture is the launchd job of TestXPCContinuedRequests.
// It answers each request with its length, SHA-256 and whether it came in
// parts. A request whose first byte is 'h' stops after its first part until
// the file "go" appears, then writes how its read ended to "end". It does
// nothing when run directly.
func TestXPCContinuedServerFixture(t *testing.T) {
	dir, service := os.Getenv("OA_LISTEN_PARTS_DIR"), os.Getenv("OA_LISTEN_PARTS_SERVICE")
	if dir == "" {
		return
	}
	if !strings.HasPrefix(dir, "/private/tmp/oa-listen-parts.") || !strings.HasPrefix(service, "com.openabstractions.test.listenparts.") {
		t.Fatal("invalid fixture namespace")
	}
	need := identity.Need{User: identity.ProofKernel, Process: identity.ProofKernel}
	inner, err := ListenFramed("xpc:"+service, need)
	if err != nil {
		t.Fatal(err)
	}
	l := Sessions(inner, SessionOptions{ContinuedRequests: os.Getenv("OA_LISTEN_PARTS_TAKE") == "1"})
	defer l.Close()
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for ctx.Err() == nil {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			call, err := ReceiveFramedContinued(ctx, conn, need, 0)
			if err != nil {
				return
			}
			defer call.Close()
			r := call.Request()
			h := sha256.New()
			first := make([]byte, 1)
			if _, err := io.ReadFull(r, first); err != nil {
				return
			}
			h.Write(first)
			if first[0] == 'h' {
				if _, err := io.CopyN(h, r, int64(DefaultMaxFrame)-1); err != nil {
					return
				}
				for {
					if _, err := os.Stat(filepath.Join(dir, "go")); err == nil {
						break
					}
					time.Sleep(instancePollInterval)
				}
				_, err := io.Copy(h, r)
				//unchecked: the test reports a missing file
				os.WriteFile(filepath.Join(dir, "end"), []byte(fmt.Sprint(err)), 0o600)
				return
			}
			n, err := io.Copy(h, r)
			if err != nil {
				return
			}
			//unchecked: the client reports a missing reply
			call.Reply(fmt.Appendf(nil, "%d %x %t", n+1, h.Sum(nil), call.Continued()))
		}()
	}
}

// startPartsServer boots the fixture as a launchd job and returns a client.
func startPartsServer(t *testing.T, take bool) (FrameClient, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/private/tmp", "oa-listen-parts.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	label := fmt.Sprintf("com.openabstractions.test.listenparts.%d.%t", os.Getpid(), take)
	target := "gui/" + strconv.Itoa(os.Getuid()) + "/" + label
	launchctl := func(args ...string) ([]byte, error) {
		return exec.Command("/bin/launchctl", args...).CombinedOutput()
	}
	flag := "0"
	if take {
		flag = "1"
	}
	escape := html.EscapeString
	log := filepath.Join(dir, "server.log")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string><string>-test.run=^TestXPCContinuedServerFixture$</string><string>-test.timeout=120s</string></array><key>EnvironmentVariables</key><dict><key>OA_LISTEN_PARTS_DIR</key><string>%s</string><key>OA_LISTEN_PARTS_SERVICE</key><string>%s</string><key>OA_LISTEN_PARTS_TAKE</key><string>%s</string><key>TMPDIR</key><string>%s</string></dict><key>MachServices</key><dict><key>%s</key><true/></dict><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>%s</string><key>StandardErrorPath</key><string>%s</string></dict></plist>`,
		escape(label), escape(exe), escape(dir), escape(label), flag, escape(os.Getenv("TMPDIR")), escape(label), escape(log), escape(log))
	path := filepath.Join(dir, "server.plist")
	if err := os.WriteFile(path, []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { launchctl("bootout", target) })
	if out, err := launchctl("bootstrap", "gui/"+strconv.Itoa(os.Getuid()), path); err != nil {
		t.Skipf("launchd gui domain unavailable: %v %s", err, out)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		select {
		case <-t.Context().Done():
			out, _ := os.ReadFile(log)
			t.Fatalf("the server did not start:\n%s", out)
		case <-time.After(instancePollInterval):
		}
	}
	client := FrameClient{Endpoint: "xpc:" + label, Timeout: time.Minute,
		Server: &ServerExpectation{Principal: identity.User{Kind: "posix", UID: os.Getuid()}, Program: exe}}
	return client, dir
}

func TestXPCContinuedRequests(t *testing.T) {
	skipUnsignedXPC(t)
	client, dir := startPartsServer(t, true)
	for _, tc := range []struct {
		name  string
		size  int
		parts bool
	}{
		{"one frame", int(DefaultMaxFrame), false},
		{"one frame and one byte", int(DefaultMaxFrame) + 1, true},
		{"three frames", 3 * int(DefaultMaxFrame), true},
		{"200 MiB", 200 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := patterned(tc.size)
			frame[0] = 'a'
			reply, err := client.ExchangeFrame(frame)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := string(reply), wantDigest(frame, tc.parts); got != want {
				t.Fatalf("receiver read %s, want %s", got, want)
			}
		})
	}
	t.Run("sender that stops", func(t *testing.T) {
		frame := patterned(8 * int(DefaultMaxFrame))
		frame[0] = 'h'
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err := client.WithContext(ctx).ExchangeFrame(frame)
		if err == nil {
			t.Fatal("a call whose handler holds its request answered")
		}
		if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(channelTestCall)
		for {
			end, err := os.ReadFile(filepath.Join(dir, "end"))
			if err == nil {
				if string(end) == "<nil>" {
					t.Fatal("the handler read a request whose sender stopped to its end")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the handler's read did not end")
			}
			time.Sleep(instancePollInterval)
		}
	})
}

func TestXPCContinuedRequestToAReceiverWithoutTheBit(t *testing.T) {
	skipUnsignedXPC(t)
	client, _ := startPartsServer(t, false)
	_, err := client.ExchangeFrame(patterned(3 * int(DefaultMaxFrame)))
	if !errors.Is(err, ErrFrameTooLarge) || !errors.Is(err, ErrRequestNotSent) {
		t.Fatalf("got %v, want ErrFrameTooLarge and ErrRequestNotSent", err)
	}
}
