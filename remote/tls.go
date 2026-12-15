// Package remote supplies explicitly trusted, mutually authenticated TLS streams
// for the shared frame protocol. Certificate identity belongs to the remote
// trust domain. Hosts map it to authorized caller scopes at their boundary.
package remote

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/openabstractions/abstraction-identity/listen"
)

const Protocol = "oa-framed/1"
const Transport = "oa-framed-mtls@1"

var ErrTrust = errors.New("remote: authentication or trust configuration refused")

// Dialer supplies explicit TLS trust and per-call admission for frame clients.
// Keep certificate keys and callbacks immutable while its clients are in use.
type Dialer struct {
	TLS          *tls.Config
	Timeout      time.Duration
	MaxFrame     uint32
	Admit        func(Peer) error
	AdmitContext func(context.Context, Peer) error
	// KeyPinned admits the server by its key alone. The server presents one
	// self-signed certificate with a valid signature, server-auth usage and the
	// dialed ServerName, and Admit or AdmitContext decides its key; a key they do
	// not admit is refused. The certificate's dates and issuer take no part.
	// RootCAs is unused.
	KeyPinned bool
	// RetryRefused makes a dial whose TCP connection the listener refused
	// connect again within the call's context: a refused connection carried
	// no byte to the peer. The pause between attempts doubles. Any other
	// failure, and a failure once the handshake began, ends the dial.
	RetryRefused bool
	// Alive, with RetryRefused, returns a channel that closes at the peer's
	// own sign of life, which ends a pause early. A nil channel waits out
	// the pause.
	Alive func() <-chan struct{}
}

// refusedFirstPause and refusedLongestPause bound the growing pause between
// connection attempts of a dial with RetryRefused.
const (
	refusedFirstPause   = 100 * time.Millisecond
	refusedLongestPause = 5 * time.Second
)

// connect opens the TCP connection to address. With RetryRefused, a refused
// connection is tried again after a pause that doubles, until it connects,
// fails another way, or ctx ends; the last refusal is the error then.
func (d Dialer) connect(ctx context.Context, address string) (net.Conn, error) {
	pause := refusedFirstPause
	for {
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err == nil || !d.RetryRefused || !connectionRefused(err) {
			return raw, err
		}
		var alive <-chan struct{}
		if d.Alive != nil {
			alive = d.Alive()
		}
		wait := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			wait.Stop()
			return nil, err
		case <-alive:
			wait.Stop()
		case <-wait.C:
		}
		pause = min(2*pause, refusedLongestPause)
	}
}

// Client returns the ordinary shared framing client over an authenticated TLS
// dialer. Registration supplies address, ServerName, trust roots and client key.
// No endpoint discovery, system-root fallback or redirect occurs here; a
// refused connection is tried again only with RetryRefused.
func Client(address string, config *tls.Config, timeout time.Duration, maxFrame uint32, admit func(Peer) error) (listen.FrameClient, error) {
	return (Dialer{TLS: config, Timeout: timeout, MaxFrame: maxFrame, Admit: admit}).Client(address)
}

// Client builds the frame client. Admission retains each dial's caller context;
// both admission callbacks must accept when both are configured.
func (d Dialer) Client(address string) (listen.FrameClient, error) {
	config, timeout, maxFrame := d.TLS, d.Timeout, d.MaxFrame
	if _, _, err := net.SplitHostPort(address); err != nil {
		return listen.FrameClient{}, fmt.Errorf("%w: explicit host:port required", ErrTrust)
	}
	pinned := d.KeyPinned
	if (d.Admit == nil && d.AdmitContext == nil) || config == nil || config.InsecureSkipVerify || config.ServerName == "" || (config.RootCAs == nil && !pinned) ||
		(len(config.Certificates) == 0 && config.GetClientCertificate == nil) {
		return listen.FrameClient{}, fmt.Errorf("%w: server name, roots and client credential required", ErrTrust)
	}
	c := config.Clone()
	if config.RootCAs != nil {
		c.RootCAs = config.RootCAs.Clone()
	}
	if pinned {
		serverName := c.ServerName
		c.InsecureSkipVerify = true
		c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinned(raw, x509.ExtKeyUsageServerAuth, serverName)
		}
	}
	c.MinVersion = tls.VersionTLS13
	c.NextProtos = []string{Protocol}
	// A fresh handshake rechecks the configured certificate trust on every call.
	c.ClientSessionCache = nil
	if c.MaxVersion != 0 && c.MaxVersion < c.MinVersion {
		return listen.FrameClient{}, fmt.Errorf("%w: TLS 1.3 required", ErrTrust)
	}
	dial := func(ctx context.Context, selected string) (net.Conn, error) {
		if selected != address {
			return nil, fmt.Errorf("%w: endpoint differs from trusted registration", ErrTrust)
		}
		// FrameClient supplies the call context before invoking the dialer.
		// The TLS handshake and admission share it with the frame exchange.
		selectedTLS := c.Clone()
		if d.Admit != nil {
			verifyAdmission(selectedTLS, d.Admit, pinned)
		}
		if d.AdmitContext != nil {
			verifyAdmission(selectedTLS, func(peer Peer) error { return d.AdmitContext(ctx, peer) }, pinned)
		}
		raw, err := d.connect(ctx, address)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, selectedTLS)
		if deadline, ok := ctx.Deadline(); ok {
			if err = conn.SetDeadline(deadline); err != nil {
				raw.Close()
				return nil, err
			}
		}
		if err = conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("%w: %w", ErrTrust, err)
		}
		state := conn.ConnectionState()
		if state.NegotiatedProtocol != Protocol || (len(state.VerifiedChains) == 0 && !pinned) {
			raw.Close()
			return nil, fmt.Errorf("%w: frame protocol or verified server chain missing", ErrTrust)
		}
		return &ownedStream{Conn: conn, raw: raw}, nil
	}
	return listen.FrameClient{Endpoint: address, Timeout: timeout, MaxFrame: maxFrame, Dialer: dial}, nil
}

// verifyAdmission retains ordinary TLS verification and any caller verifier.
// The fixed callback reads the owner's current pin policy on every handshake.
// It must be bounded and must not mutate TLS configuration or prompt the user.
// With pinned set, verifyPinned checked the peer in place of a chain.
func verifyAdmission(config *tls.Config, admit func(Peer) error, pinned bool) {
	previous := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if previous != nil {
			if err := previous(state); err != nil {
				return err
			}
		}
		verified, err := peer(state, pinned)
		if err != nil {
			return err
		}
		if err := admit(verified); err != nil {
			return fmt.Errorf("%w: peer key refused: %w", ErrTrust, err)
		}
		return nil
	}
}

// TLS Close can start a fresh close-notify write timeout. Frame ownership ends
// by closing TCP directly, keeping cleanup inside the existing call budget.
type ownedStream struct {
	*tls.Conn
	raw net.Conn
}

func (c *ownedStream) Close() error { return c.raw.Close() }

// Peer is receiving-side verified certificate evidence. Key identifies its public
// key across certificate renewal. Policy decides whether that key maps to an
// existing logical caller; accepting a CA alone grants no capability authority.
type Peer struct {
	Certificate *x509.Certificate
	Key         [32]byte
}

func peer(state tls.ConnectionState, pinned bool) (Peer, error) {
	if state.NegotiatedProtocol != Protocol || (len(state.VerifiedChains) == 0 && !pinned) || len(state.PeerCertificates) == 0 || (pinned && len(state.PeerCertificates) != 1) {
		return Peer{}, ErrTrust
	}
	cert := state.PeerCertificates[0]
	return Peer{Certificate: cert, Key: sha256.Sum256(cert.RawSubjectPublicKeyInfo)}, nil
}

// verifyPinned admits exactly one self-signed certificate whose signature
// verifies under its own key, which carries usage, and which names host when
// host is set. Dates and issuer are not checked; admission decides the key.
// The TLS handshake proves possession of the private key.
func verifyPinned(raw [][]byte, usage x509.ExtKeyUsage, host string) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: one pinned certificate required", ErrTrust)
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTrust, err)
	}
	if cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil || !slices.Contains(cert.ExtKeyUsage, usage) {
		return fmt.Errorf("%w: pinned certificate signature or usage", ErrTrust)
	}
	if host != "" && cert.VerifyHostname(host) != nil {
		return fmt.Errorf("%w: pinned certificate name", ErrTrust)
	}
	return nil
}
