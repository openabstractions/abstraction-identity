//go:build darwin

package identity

import (
	"fmt"
	"time"
)

// On macOS the client socket's LOCAL_PEERTOKEN follows the server socket's
// most recent writer (ID-M1). On an inherited endpoint only the engine's
// tree holds the server's accepted socket, and before its first write the
// token names the listener's creator, this process. The binding admits
// either at bind and at every recheck; a stranger that listens at the path
// names itself and is refused.
type inheritedServerDarwinBinding struct {
	fd  int
	job TreeContains
}

func bindInheritedServer(h Handle, job TreeContains) (binder, *Peer, error) {
	b := &inheritedServerDarwinBinding{fd: int(h), job: job}
	process, err := b.server()
	if err != nil {
		return nil, nil, err
	}
	p := &Peer{
		Platform:   "darwin",
		Transport:  string(TransportUnix),
		ObservedAt: time.Now(),
		User:       unknown[User]("user", "not read for an inherited endpoint's server"),
		Process: attr("process", process, ProofPID,
			"LOCAL_PEERTOKEN names the server socket's most recent writer; on an inherited endpoint that is this launcher or a member of the engine's job"),
		Path:    unknown[string]("path", "not read for an inherited endpoint's server"),
		Package: unknown[string]("package", "not read for an inherited endpoint's server"),
		Code:    unknown[Code]("code", "not read for an inherited endpoint's server"),
	}
	p.note("inherited endpoint: the server end is the engine's job; pid %d is this launcher or a member of that job", process.PID)
	return b, p, nil
}

// server reads the process the kernel names now and applies the rule.
func (b *inheritedServerDarwinBinding) server() (Process, error) {
	token, err := peerAuditToken(b.fd)
	if err != nil {
		return Process{}, fmt.Errorf("%w: LOCAL_PEERTOKEN: %v", ErrNoBinding, err)
	}
	pid := int(token.pid())
	started, err := processStartTime(pid)
	if err != nil {
		return Process{}, fmt.Errorf("%w: pid %d could not be read: %v", ErrPeerGone, pid, err)
	}
	// The start time was read by number; the token read again with the same
	// pid and pidversion proves it was read of the process the token named.
	again, err := peerAuditToken(b.fd)
	if err != nil || again.pid() != token.pid() || again.pidversion() != token.pidversion() {
		return Process{}, fmt.Errorf("%w: the inherited endpoint's server changed while pid %d was read", ErrPeerMoved, pid)
	}
	process := Process{PID: pid, StartTime: started}
	if err := inheritedServerAdmits(process, b.job); err != nil {
		return Process{}, err
	}
	return process, nil
}

// recheck reads the writer again; a socket with no process behind it is the
// server having gone, which contradicts nothing.
func (b *inheritedServerDarwinBinding) recheck() error {
	if _, err := peerAuditToken(b.fd); err != nil {
		return nil
	}
	_, err := b.server()
	return err
}

func (b *inheritedServerDarwinBinding) alive() (bool, error) {
	_, err := peerAuditToken(b.fd)
	return err == nil, nil
}

func (b *inheritedServerDarwinBinding) release() error { return nil }
