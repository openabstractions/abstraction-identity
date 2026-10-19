//go:build linux

package listen

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

const (
	unixFrameFixtureMode = "OA_TEST_UNIX_FRAME_PEER"
	unixFrameFixturePath = "OA_TEST_UNIX_FRAME_PATH"
	unixFrameBudget      = 10 * time.Second // bounds the local listener and both fixture processes
)

func TestLinuxUnixFramePeerHelper(t *testing.T) {
	switch os.Getenv(unixFrameFixtureMode) {
	case "connecting process":
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Getenv(unixFrameFixturePath), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(unixFrameBudget)); err != nil {
			t.Fatal(err)
		}
		socket, err := conn.File()
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		control := os.NewFile(3, "holder control")
		defer control.Close()
		child := exec.Command(os.Args[0], "-test.run=^TestLinuxUnixFramePeerHelper$")
		child.Env = append(os.Environ(), unixFrameFixtureMode+"=socket holder")
		child.ExtraFiles = []*os.File{socket, control}
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		if err := child.Process.Release(); err != nil {
			t.Fatal(err)
		}
		if err := writeUint32(conn, sessionFlag|1); err != nil {
			t.Fatal(err)
		}
		ack, _, err := readUint32(conn)
		if err != nil || ack != sessionAccept {
			t.Fatalf("session acknowledgement %#x, %v", ack, err)
		}
		if _, err := conn.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		// The driver keeps this process alive until the first frame is admitted.
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
	case "socket holder":
		file := os.NewFile(3, "fixture socket")
		defer file.Close()
		control := os.NewFile(4, "holder control")
		defer control.Close()
		if _, err := io.ReadFull(control, make([]byte, 1)); err != nil {
			return // the driver abandoned the fixture
		}
		conn, err := net.FileConn(file)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(unixFrameBudget)); err != nil {
			t.Fatal(err)
		}
		header, _, err := readUint32(conn)
		if err != nil || header != sessionFlag|1 {
			t.Fatalf("in-flight reply header %#x, %v", header, err)
		}
		body, err := readFrameBody(conn, 1, DefaultMaxFrame)
		if err != nil || string(body) != "a" {
			t.Fatalf("in-flight reply %q, %v", body, err)
		}
		if err := writeUint32(conn, sessionFlag|1); err != nil {
			t.Fatal(err)
		}
		// The service may refuse after reading the header. Any following test
		// body is inert and the server's admission result is checked directly.
		_, _ = conn.Write([]byte("b"))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("the socket was not retired after refusal: %v", err)
		}
		if _, err := os.Stdout.Write([]byte("fixture holder observed the refusal\n")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinuxUnixAdmittedFrameRepliesAndNextFrameRefusesAfterPeerExit(t *testing.T) {
	if !identity.Ceiling().Bindable {
		t.Skip("the kernel does not bind AF_UNIX peers")
	}
	ctx, cancel := context.WithTimeout(t.Context(), unixFrameBudget)
	defer cancel()
	endpoint := framedEndpoint(t)
	listener, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	sessions := Sessions(listener, SessionOptions{})
	t.Cleanup(func() { _ = sessions.Close() })

	holderRead, holderWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer holderRead.Close()
	defer holderWrite.Close()
	outputRead, outputWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outputRead.Close()
	defer outputWrite.Close()
	if err := outputRead.SetReadDeadline(time.Now().Add(unixFrameBudget)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLinuxUnixFramePeerHelper$")
	cmd.Env = append(os.Environ(), unixFrameFixtureMode+"=connecting process", unixFrameFixturePath+"="+endpoint)
	cmd.ExtraFiles = []*os.File{holderRead}
	cmd.Stdout, cmd.Stderr = outputWrite, outputWrite
	exitPeer, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer exitPeer.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = outputWrite.Close()
	_ = holderRead.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	type arrival struct {
		call *FramedCall
		err  error
	}
	receive := func() arrival {
		t.Helper()
		received := make(chan arrival, 1)
		go func() {
			conn, err := sessions.Accept()
			if err != nil {
				received <- arrival{err: err}
				return
			}
			call, err := ReceiveFramed(ctx, conn, Program, 0)
			received <- arrival{call: call, err: err}
		}()
		select {
		case result := <-received:
			return result
		case <-ctx.Done():
			t.Fatalf("waiting for the disposable framed connection: %v", ctx.Err())
			return arrival{}
		}
	}
	first := receive()
	if first.err != nil {
		t.Fatal(first.err)
	}
	defer first.call.Close()
	peer, err := first.call.Peer()
	if err != nil {
		t.Fatal(err)
	}
	process, err := peer.Process.AtLeast(identity.ProofKernel)
	if err != nil || process.PID != cmd.Process.Pid || string(first.call.Frame) != "a" {
		t.Fatalf("first frame was not bound to the fixture connector: %+v, %v", process, err)
	}
	if err := exitPeer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := first.call.Recheck(); !errors.Is(err, identity.ErrPeerGone) {
		t.Fatalf("recheck after the bound process exited = %v", err)
	}
	if _, err := holderWrite.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := first.call.Reply(first.call.Frame); err != nil {
		t.Fatalf("reply to admitted frame: %v", err)
	}
	if err := first.call.Close(); err != nil {
		t.Fatal(err)
	}
	second := receive()
	if second.call != nil || !errors.Is(second.err, identity.ErrPeerGone) {
		if second.call != nil {
			_ = second.call.Close()
		}
		t.Fatalf("new frame after peer exit was not refused: %v", second.err)
	}
	witness, err := io.ReadAll(io.LimitReader(outputRead, 4096))
	if err != nil || !strings.Contains(string(witness), "fixture holder observed the refusal") {
		t.Fatalf("fixture holder receipt %q, %v", witness, err)
	}
}
