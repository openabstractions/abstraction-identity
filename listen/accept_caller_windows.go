package listen

import (
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/fileid"
	"golang.org/x/sys/windows"
)

// acceptCaller is the caller of a pipe connection just accepted, before it
// sends a byte. Windows binds a pipe only after its first read, so the
// caller is named from the pipe's client process: its account and program,
// as CallerOf names them. A process whose image path cannot be read is
// named by the process, as an unproven caller is; a client that cannot be
// named at all is not named.
func acceptCaller(c Conn) (RequestCaller, bool) {
	// An accepted pipe arrives wrapped for channel I/O.
	if cp, ok := c.(*channelPipe); ok {
		c, _ = cp.conn.(Conn)
	}
	p, ok := c.(*pipeConn)
	if !ok {
		return RequestCaller{}, false
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(p.h), &pid); err != nil {
		return RequestCaller{}, false
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return RequestCaller{}, false
	}
	defer windows.CloseHandle(proc)
	// A process created after the pipe connected took a reused id.
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(proc, &creation, &exit, &kernel, &user); err != nil {
		return RequestCaller{}, false
	}
	started := time.Unix(0, creation.Nanoseconds())
	if !p.at.IsZero() && started.After(p.at) {
		return RequestCaller{}, false
	}
	// The account is read when the token allows; a higher-integrity client
	// is still named by its program.
	caller := RequestCaller{kind: "local"}
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err == nil {
		if tu, err := tok.GetTokenUser(); err == nil {
			caller.account = "windows:" + tu.User.Sid.String()
		}
		tok.Close()
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(proc, 0, &buf[0], &n); err == nil {
		path := windows.UTF16ToString(buf[:n])
		if caller.program = fileid.ProgramKey(path); caller.program == "" {
			caller.program = fileid.PathNameKey(path)
		}
		if caller.program != "" {
			return caller, true
		}
	}
	if caller.account == "" {
		return RequestCaller{}, false
	}
	caller.program = unprovenProgram(identity.Process{PID: int(pid), StartTime: started}, nil)
	caller.unproven = caller.program != ""
	if !caller.unproven {
		return RequestCaller{}, false
	}
	return caller, true
}
