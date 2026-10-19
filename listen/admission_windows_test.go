//go:build windows

package listen

import (
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A hundred native admission runs took under a second. Allow five seconds
// for the accept goroutine to run on a busy host.
const descriptorProbeAcceptLimit = 5 * time.Second

// doorOf reads one waiting instance's descriptor through a client handle.
// Keep the client open until Accept has made the next instance available.
func doorOf(t *testing.T, name string, listener Listener) []string {
	t.Helper()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(name), windows.READ_CONTROL, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sd.SACL(); err != nil {
		t.Fatalf("the door lost its label: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("no access list: %v", err)
	}
	var out []string
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		out = append(out, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String())
	}
	accepted := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			err = conn.Close()
		}
		accepted <- err
	}()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("accept the descriptor probe: %v", err)
		}
	case <-time.After(descriptorProbeAcceptLimit):
		t.Fatal("the live descriptor probe was not accepted")
	}
	return out
}

// TestAdmissionWidensALiveDoor: a container admitted while a listener runs
// is in the pipe's door at once, for the instances already waiting and those
// made after a connection; a listener made later admits it from the start;
// the admission never names a group (ID-K1).
func TestAdmissionWidensALiveDoor(t *testing.T) {
	const first = "S-1-15-2-46109015-3609682755-774105003-2280802390-3893791985-4224396588-3737174395"
	const second = "S-1-15-2-1-2-3-4-5-6-7"
	name := fmt.Sprintf(`\\.\pipe\oa-test-admit-%d`, os.Getpid())
	a, err := OpenAdmission([]string{name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if got := doorOf(t, name, l); len(got) != 1 || got[0] != user.User.Sid.String() {
		t.Fatalf("the door before admission: %v", got)
	}
	if err := a.Admit(first); err != nil {
		t.Fatal(err)
	}
	if got := doorOf(t, name, l); len(got) != 2 || got[1] != first {
		t.Fatalf("the door after admission: %v", got)
	}
	if err := a.Admit(first, second); err != nil {
		t.Fatal(err)
	}
	if got := doorOf(t, name, l); len(got) != 3 || got[1] != first || got[2] != second {
		t.Fatalf("the door after a second admission: %v", got)
	}
	for _, group := range []string{"S-1-15-2-1", "S-1-15-2-2", user.User.Sid.String()} {
		if err := a.Admit(group); err == nil {
			t.Fatalf("%s was admitted", group)
		}
	}
	if got := a.Containers(); len(got) != 2 {
		t.Fatalf("containers %v", got)
	}
	if err := a.Revoke(second); err != nil {
		t.Fatal(err)
	}
	if got := doorOf(t, name, l); len(got) != 2 || got[1] != first {
		t.Fatalf("the door after a revoke: %v", got)
	}
	if err := a.Admit(second); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if got := doorOf(t, name, again); len(got) != 3 {
		t.Fatalf("a new listener's door: %v", got)
	}
}
