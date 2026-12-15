//go:build linux

package identity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	unixNamespaceMode      = "OA_TEST_UNIX_IMAGE_NAMESPACE_MODE"
	unixNamespacePath      = "OA_TEST_UNIX_IMAGE_NAMESPACE_SOCKET"
	unixNamespaceParent    = "OA_TEST_UNIX_IMAGE_NAMESPACE_PARENT"
	unixNamespaceProgram   = "OA_TEST_UNIX_IMAGE_NAMESPACE_PROGRAM"
	unixNamespaceSecond    = "OA_TEST_UNIX_IMAGE_NAMESPACE_SECOND"
	unixNamespaceBudget    = 15 * time.Second // bound setup and cleanup of the private namespace peer
	unixNamespaceReadiness = 'r'
	unixNamespaceDenied    = 's'
)

func TestLinuxUnixImageNamespaceHelper(t *testing.T) {
	mode := os.Getenv(unixNamespaceMode)
	if mode == "" {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	namespace, err := os.Readlink("/proc/self/ns/mnt")
	parent := os.Getenv(unixNamespaceParent)
	if err != nil || parent == "" || namespace == parent {
		t.Fatalf("fixture has no separate mount namespace: %v", err)
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		t.Fatalf("fixture has no private single-user mapping: %v", err)
	}
	if mode == "continue" {
		conn, err := net.Dial("unix", os.Getenv(unixNamespacePath))
		if errors.Is(err, syscall.EACCES) {
			// A host security module can refuse a namespaced peer's connect.
			writeUnixNamespaceMarker(t, unixNamespaceDenied)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		writeUnixNamespaceMarker(t, unixNamespaceReadiness)
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}
	program := os.Getenv(unixNamespaceProgram)
	if mode == "different" {
		second := os.Getenv(unixNamespaceSecond)
		folder := filepath.Dir(program)
		info, err := os.Lstat(folder)
		if err != nil || !filepath.IsAbs(program) || filepath.Base(program) != "first" ||
			filepath.Dir(second) != folder || filepath.Base(second) != "second" ||
			!info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("fixture files are outside their private folder: %v", err)
		}
		// Isolate propagation in the fixture's own user/mount namespace.
		// Both files are copies of this inert test binary in one private folder.
		for _, action := range []struct {
			from, to string
			flags    uintptr
		}{{"", "/", unix.MS_REC | unix.MS_PRIVATE}, {second, program, unix.MS_BIND}} {
			if err := unix.Mount(action.from, action.to, "", action.flags, ""); err != nil {
				if unixNamespaceUnsupported(err) {
					writeUnixNamespaceMarker(t, unixNamespaceDenied)
					return
				}
				t.Fatal(err)
			}
		}
	}
	t.Setenv(unixNamespaceMode, "continue")
	if err := unix.Exec(program, []string{program, "-test.run=^TestLinuxUnixImageNamespaceHelper$"}, os.Environ()); err != nil {
		t.Fatal(err)
	}
}

func writeUnixNamespaceMarker(t *testing.T, status byte) {
	t.Helper()
	control := os.NewFile(3, "namespace fixture control")
	defer control.Close()
	if _, err := control.Write([]byte{status}); err != nil {
		t.Fatal(err)
	}
}

func unixNamespaceUnsupported(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP)
}

func TestLinuxUnixBindChecksImageIdentityAcrossMountNamespaces(t *testing.T) {
	if ok, why := pidfdSupport(); !ok {
		t.Skip(why)
	}
	namespace, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "owned")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	program, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, path := range []string{program, second} {
		if err := os.WriteFile(path, binary, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if sameFile(program, second) {
		t.Fatal("fixture files must have distinct inodes")
	}
	for _, test := range []struct {
		mode string
		file string
	}{{"same", program}, {"different", second}} {
		t.Run(test.mode, func(t *testing.T) {
			listener, socket := listenUnix(t)
			ctx, cancel := context.WithTimeout(t.Context(), unixNamespaceBudget)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestLinuxUnixImageNamespaceHelper$")
			cmd.Env = append(os.Environ(), unixNamespaceMode+"="+test.mode, unixNamespacePath+"="+socket,
				unixNamespaceParent+"="+namespace, unixNamespaceProgram+"="+program, unixNamespaceSecond+"="+second)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
			}
			var diagnostics bytes.Buffer
			cmd.Stdout, cmd.Stderr = &diagnostics, &diagnostics
			control, childControl, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer control.Close()
			defer childControl.Close()
			cmd.ExtraFiles = []*os.File{childControl}
			hold, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Close()
			if err := cmd.Start(); err != nil {
				if unixNamespaceUnsupported(err) {
					t.Skipf("the host denies isolated user/mount namespaces: %v", err)
				}
				t.Fatal(err)
			}
			defer func() {
				_ = hold.Close()
				if err := cmd.Wait(); err != nil {
					t.Errorf("namespace fixture process: %v\n%s", err, diagnostics.Bytes())
				}
			}()
			if err := childControl.Close(); err != nil {
				t.Fatal(err)
			}
			ready := make([]byte, 1)
			if _, err := io.ReadFull(control, ready); err != nil {
				t.Fatalf("waiting for the disposable mount namespace peer: %v", err)
			}
			if ready[0] == unixNamespaceDenied {
				t.Skip("the host denies the isolated namespace a fixture-local bind mount or connect")
			}
			if ready[0] != unixNamespaceReadiness {
				t.Fatalf("unexpected namespace fixture marker %#x", ready[0])
			}
			conn, at := acceptOnly(t, listener)
			procExe := "/proc/" + itoa(cmd.Process.Pid) + "/exe"
			got, err := os.Readlink(procExe)
			if err != nil || got != program || !sameFile(procExe, test.file) {
				t.Fatalf("kernel image was %q (%v), want the expected inode at %q", got, err, program)
			}
			binding, err := BindConn(conn, &Options{ConnectedAt: at})
			if binding != nil {
				defer binding.Close()
			}
			if test.mode == "different" {
				if !errors.Is(err, ErrNoBinding) || binding != nil {
					t.Fatalf("same path and different peer inode: binding=%v, %v", binding, err)
				}
			} else if err != nil || binding == nil {
				t.Fatalf("matching path and inode: binding=%v, %v", binding, err)
			} else if _, err := binding.Peer(); err != nil {
				t.Fatalf("recheck of the same namespace file: %v", err)
			}
		})
	}
}
