//go:build oa_identitytest && linux

package identity

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const signedPeerSocket = "OA_TEST_SIGNED_PEER_SOCKET"

// TestLinuxSignedPeerHelper is the peer: a copy of this test binary that
// connects and holds the connection until its stdin closes.
func TestLinuxSignedPeerHelper(t *testing.T) {
	path := os.Getenv(signedPeerSocket)
	if path == "" {
		return
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.Copy(io.Discard, os.Stdin)
}

// homeProgram copies this test binary to name in a new folder under the
// home folder, with content appended, and is its path.
func homeProgram(t *testing.T, name string, extra []byte) (string, []byte) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "oa-signed-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	image = append(image, extra...)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, image, 0o700); err != nil {
		t.Fatal(err)
	}
	return path, image
}

// connectedPeer runs program as a peer and is the peer as identity reads
// its connection.
func connectedPeer(t *testing.T, program string) *Peer {
	t.Helper()
	if ok, why := pidfdSupport(); !ok {
		t.Skip(why)
	}
	listener, socket := listenUnix(t)
	cmd := exec.CommandContext(t.Context(), program, "-test.run=^TestLinuxSignedPeerHelper$")
	cmd.Env = append(os.Environ(), signedPeerSocket+"="+socket)
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hold.Close(); cmd.Wait() })
	conn, at := acceptOnly(t, listener)
	binding, err := BindConn(conn, &Options{ConnectedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { binding.Close() })
	p, err := binding.Peer()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func writeSignature(t *testing.T, program string, sig []byte) {
	t.Helper()
	if err := os.WriteFile(program+DetachedSignatureSuffix, sig, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLinuxListedCertificateStandsAsDevPublisher: a program in a home
// folder signed with a listed certificate stands as that publisher's
// product, named by its file name, and a re-signed rebuild at another path
// has the same subject.
func TestLinuxListedCertificateStandsAsDevPublisher(t *testing.T) {
	signer := newTestSigner(t, "OA Test Developer")
	IdentityTestDevTrust(t, []DevKey{signer.DevKey("acme")})
	var subjects []string
	for _, build := range [][]byte{nil, []byte("rebuild")} {
		program, image := homeProgram(t, "acme-tool", build)
		writeSignature(t, program, signer.Sign(t, image))
		p := connectedPeer(t, program)
		code, proof := p.Code.Get()
		subject, ok := PublisherSubjectOf(p)
		if proof != ProofBound || !code.Trusted || !ok {
			t.Fatalf("%s: code %+v at %v, subject %q %v", program, code, proof, subject, ok)
		}
		subjects = append(subjects, subject)
	}
	if want := DevPublisherSubjectPrefix + "acme/acme-tool"; subjects[0] != want || subjects[1] != want {
		t.Fatalf("subjects %q, want %q for both builds", subjects, want)
	}
}

// TestLinuxUnlistedCertificateReadsAsUnsigned: an intact signature by a
// certificate the trust list does not hold names no publisher.
func TestLinuxUnlistedCertificateReadsAsUnsigned(t *testing.T) {
	IdentityTestDevTrust(t, []DevKey{newTestSigner(t, "OA Test Listed").DevKey("acme")})
	program, image := homeProgram(t, "acme-tool", nil)
	writeSignature(t, program, newTestSigner(t, "OA Test Stranger").Sign(t, image))
	p := connectedPeer(t, program)
	code, proof := p.Code.Get()
	if proof != ProofUnsigned || code.Trusted || code.Status != statusUnlistedSigner {
		t.Fatalf("code %+v at %v", code, proof)
	}
	if subject, ok := PublisherSubjectOf(p); ok {
		t.Fatalf("an unlisted signer stands as %q", subject)
	}
}

// TestLinuxImageChangedAfterSigningReadsAsUnsigned: a program whose bytes
// differ from what its listed signer signed reads as unsigned.
func TestLinuxImageChangedAfterSigningReadsAsUnsigned(t *testing.T) {
	signer := newTestSigner(t, "OA Test Developer")
	IdentityTestDevTrust(t, []DevKey{signer.DevKey("acme")})
	program, image := homeProgram(t, "acme-tool", nil)
	writeSignature(t, program, signer.Sign(t, image))
	f, err := os.OpenFile(program, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("changed"))
	f.Close()
	p := connectedPeer(t, program)
	code, proof := p.Code.Get()
	if proof != ProofUnsigned || code.Trusted {
		t.Fatalf("code %+v at %v", code, proof)
	}
	if subject, ok := PublisherSubjectOf(p); ok {
		t.Fatalf("a changed image stands as %q", subject)
	}
}
