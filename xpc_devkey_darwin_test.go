//go:build darwin && cgo

package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// devPublisherFixture is the runtime role of the XPC development key rows:
// it lists the entries in $OA_HANDOFF_DEVKEYS, binds each of the next
// $OA_HANDOFF_CALLS requests, answers with the publisher subject the
// binding names, and writes the answers as its result.
func devPublisherFixture(t *testing.T, service, dir string, write func(string, string)) {
	var keys []DevKey
	files, _ := filepath.Glob(filepath.Join(os.Getenv("OA_HANDOFF_DEVKEYS"), "*.json"))
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			write("result", "read entry: "+err.Error())
			return
		}
		key, err := DecodeDevTrustEntry(filepath.Base(path), raw, "darwin")
		if err != nil {
			write("result", "decode entry: "+err.Error())
			return
		}
		keys = append(keys, key)
	}
	devTrust.mu.Lock()
	devTrust.folder, devTrust.keys, devTrust.read, devTrust.unwatched = devTrust.configured, keys, true, false
	devTrust.gen++
	devTrust.mu.Unlock()
	listener, err := OpenXPCListener(service, 1<<16)
	if err != nil {
		write("result", "listen: "+err.Error())
		return
	}
	defer listener.Close()
	var calls int
	fmt.Sscanf(os.Getenv("OA_HANDOFF_CALLS"), "%d", &calls)
	var answers []string
	for len(answers) < calls {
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
		subject, ok := PublisherSubjectOf(binding.Captured())
		if !ok {
			subject = "none"
		}
		answer := string(request.Frame()) + " " + subject
		answers = append(answers, answer)
		request.Reply([]byte(answer))
		request.Close()
	}
	write("result", strings.Join(answers, "\n"))
}

// devSignedCallers signs copies of this test binary, hardened, with one new
// oa-test identity and identifier org.example.devtool, and returns them
// with the identity's certificate DER.
func devSignedCallers(t *testing.T, names ...string) (map[string]string, []byte) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	paths := map[string]string{}
	var files []string
	for _, name := range names {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o700); err != nil {
			t.Fatal(err)
		}
		paths[name] = path
		files = append(files, path)
	}
	var tag [6]byte
	if _, err := rand.Read(tag[:]); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/bin/bash", "-c", devSignScript)
	cmd.Env = append(os.Environ(), "OA_DIR="+dir, "OA_TEST_TAG=oa-test-"+hex.EncodeToString(tag[:]), "OA_IDENT=org.example.devtool",
		"OA_FILES="+strings.Join(files, " "), "OA_SIGN_OPTIONS=--options runtime,library")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("no codesign identity here: %v %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "c.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("no certificate")
	}
	return paths, block.Bytes
}

// The macOS rows of the development key matrix, over XPC with programs a
// real keychain identity signed: a listed key names its dev-publisher
// subject and its rebuild names the same one; a rotated key for the same
// publisher names it too; an unlisted key names no publisher.
func TestXPCDevKeyNamesItsPublisher(t *testing.T) {
	skipUnsignedXPC(t)
	listed, listedDER := devSignedCallers(t, "build-1", "build-2")
	rotated, rotatedDER := devSignedCallers(t, "rotated")
	unlisted, _ := devSignedCallers(t, "unlisted")
	entries := t.TempDir()
	for _, der := range [][]byte{listedDER, rotatedDER} {
		name, raw, err := EncodeDevTrustEntry(DevKey{Platform: "darwin", PublicKey: der, Publisher: "oa-test-dev", Created: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(entries, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	order := []string{"build-1", "build-2", "rotated", "unlisted"}
	callers := map[string]string{"build-1": listed["build-1"], "build-2": listed["build-2"], "rotated": rotated["rotated"], "unlisted": unlisted["unlisted"]}
	job := startHandoffFixture(t, "devpublisher", map[string]string{"OA_HANDOFF_DEVKEYS": entries, "OA_HANDOFF_CALLS": fmt.Sprint(len(order))})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range order {
		var last error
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
	subject := DevPublisherSubjectPrefix + "oa-test-dev/org.example.devtool"
	want := strings.Join([]string{"build-1 " + subject, "build-2 " + subject, "rotated " + subject, "unlisted none"}, "\n")
	if got := job.wait(t); got != want {
		t.Fatalf("bindings:\n%s\nwant:\n%s", got, want)
	}
}
