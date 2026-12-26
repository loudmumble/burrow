// Package transport defines the universal Transport interface for Burrow and
// provides shared utilities (backoff, registry) used by all transport
// implementations. Concrete transports live in sub-packages (ws/, raw/).
package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"math"
	"math/rand/v2"
	"net"
	"strings"
	"time"
)

// ErrTransportClosed is returned when the transport has been shut down.
var ErrTransportClosed = errors.New("transport: closed")

const verifiedClientIdentityPrefix = "mtls-sha256:"

// authenticatedIdentityConn carries identity established by a transport's TLS
// implementation when the returned net.Conn does not expose crypto/tls state.
type authenticatedIdentityConn struct {
	net.Conn
	identity string
}

func (c *authenticatedIdentityConn) AuthenticatedIdentity() string {
	return c.identity
}

// VerifiedClientIdentity derives an immutable agent identity from the leaf
// certificate in a verified client chain. Unverified peer certificates never
// produce an identity.
func VerifiedClientIdentity(state tls.ConnectionState) string {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return ""
	}
	sum := sha256.Sum256(state.VerifiedChains[0][0].Raw)
	return verifiedClientIdentityPrefix + hex.EncodeToString(sum[:])
}

// WithAuthenticatedIdentity attaches a TLS-verified identity to a virtual
// transport connection. Connections without an identity remain unchanged.
func WithAuthenticatedIdentity(conn net.Conn, identity string) net.Conn {
	if identity == "" {
		return conn
	}
	return &authenticatedIdentityConn{Conn: conn, identity: identity}
}

// PeerIdentity returns the TLS-verified client credential identity associated
// with conn. For raw TLS it completes the handshake before reading verified
// chains; virtual transports provide the identity captured by their TLS stack.
func PeerIdentity(conn net.Conn) (string, error) {
	if provider, ok := conn.(interface{ AuthenticatedIdentity() string }); ok {
		return provider.AuthenticatedIdentity(), nil
	}
	if tlsConn, ok := conn.(*tls.Conn); ok {
		if err := tlsConn.Handshake(); err != nil {
			return "", err
		}
		return VerifiedClientIdentity(tlsConn.ConnectionState()), nil
	}
	return "", nil
}

// Transport is the universal interface for all burrow transports.
// Every transport produces net.Conn that yamux can multiplex.
type Transport interface {
	// Listen starts accepting connections on addr. Non-blocking.
	Listen(ctx context.Context, addr string, tlsCfg *tls.Config) error
	// Accept returns the next inbound connection. Blocks until available.
	Accept() (net.Conn, error)
	// Dial connects to a remote transport endpoint and returns a net.Conn.
	Dial(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error)
	// Close shuts down the transport.
	Close() error
	// Addr returns the actual listen address after Listen.
	Addr() string
	// Name returns the transport identifier (e.g. "ws", "dns", "icmp", "tcp", "raw").
	Name() string
}

// ProxyConfig holds HTTP/NTLM proxy settings for transports that support proxying.
type ProxyConfig struct {
	URL  string
	User string
	Pass string
	NTLM bool
}

// ProxySetter is implemented by transports that support proxy configuration
// (HTTP and WebSocket). Call SetProxy before Dial to route connections
// through an HTTP/HTTPS proxy, with optional NTLM authentication.
type ProxySetter interface {
	SetProxy(cfg ProxyConfig)
}

// Profile holds configurable HTTP/WS/TLS/polling traffic profile settings.
type Profile struct {
	HostHeader string            // Custom HTTP Host header / gRPC authority
	SNI        string            // Custom TLS ServerName (SNI)
	HTTPPath   string            // Custom URL path or prefix (ws, http)
	Headers    map[string]string // Extra HTTP headers / gRPC metadata
	PollJitter int               // Polling interval jitter percentage (0-100)
}

// ProfileSetter is implemented by transports that support traffic profile
// customization (ws, http, grpc, doh, dns).
type ProfileSetter interface {
	SetProfile(p Profile)
}

// JitterDuration applies +/- pct% uniform random jitter to base.
// pct is clamped to [0, 100]. Returns base unchanged when pct <= 0.
func JitterDuration(base time.Duration, pct int) time.Duration {
	if pct <= 0 || base <= 0 {
		return base
	}
	if pct > 100 {
		pct = 100
	}
	spread := float64(base) * (float64(pct) / 100.0)
	delta := (rand.Float64()*2 - 1) * spread
	d := time.Duration(float64(base) + delta)
	if d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

// Retrier is implemented by transports that support connection retries
// with exponential backoff within a single Dial attempt. Transports that
// don't implement this interface will fall back to the outer agent retry loop.
type Retrier interface {
	DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error)
}

// Registry maps transport names to constructor functions.
// Sub-packages register themselves via init().
var Registry = map[string]func() Transport{}

// NetworkForAddr returns the appropriate network string for the given address.
// To ensure absolute network stability in dual-stack environments, it mandates
// IPv4 (tcp4/udp4) by default for both hostnames and numeric literals.
// IPv6 (tcp6/udp6) is only returned if the address explicitly contains brackets
// (e.g., "[::1]:443").
func NetworkForAddr(addr string, proto string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
	}
	// IPv4-mapped IPv6 literals (e.g. "[::ffff:127.0.0.1]:443") have a non-nil To4().
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return proto + "4"
	}
	// If explicitly IPv6 (e.g. "[::1]:443" -> host "::1", or scoped "fe80::1%eth0"), use tcp6/udp6.
	if strings.Contains(host, ":") {
		return proto + "6"
	}
	// Otherwise, mandate IPv4 (tcp4/udp4) to avoid IPv6 fallback instability.
	return proto + "4"
}

// Backoff computes exponential backoff with jitter.
// Sequence (base=1s): ~1s, ~2s, ~4s, ~8s, ..., capped at 15min.
func Backoff(base time.Duration, attempt int) time.Duration {
	delay := float64(base) * math.Pow(2, float64(attempt))
	maxDelay := float64(15 * time.Minute)
	if delay > maxDelay {
		delay = maxDelay
	}
	// Add 10% jitter
	jitter := delay * 0.1 * (rand.Float64()*2 - 1)
	return time.Duration(delay + jitter)
}

// TuneConn applies TCP_NODELAY, enlarged socket buffers (4 MiB each), and
// TCP keepalive (30s interval) to any net.Conn that wraps a *net.TCPConn.
// It handles both *net.TCPConn directly and *tls.Conn (which exposes the
// underlying conn via NetConn()). Keepalive prevents NAT/firewall state
// tables from expiring idle connections. Errors are silently ignored —
// tuning is best-effort.
func TuneConn(c net.Conn) {
	var tc *net.TCPConn
	switch v := c.(type) {
	case *net.TCPConn:
		tc = v
	case *tls.Conn:
		if raw, ok := v.NetConn().(*net.TCPConn); ok {
			tc = raw
		}
	case *net.UDPConn:
		_ = v.SetReadBuffer(4 * 1024 * 1024)
		_ = v.SetWriteBuffer(4 * 1024 * 1024)
		return
	}
	if tc == nil {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetReadBuffer(4 * 1024 * 1024)
	_ = tc.SetWriteBuffer(4 * 1024 * 1024)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
}

// TunePacketConn applies enlarged socket buffers (4 MiB each) to datagram-based
// connections like UDP or raw IP. Errors are silently ignored.
func TunePacketConn(pc net.PacketConn) {
	switch v := pc.(type) {
	case *net.UDPConn:
		_ = v.SetReadBuffer(4 * 1024 * 1024)
		_ = v.SetWriteBuffer(4 * 1024 * 1024)
	case *net.IPConn:
		_ = v.SetReadBuffer(4 * 1024 * 1024)
		_ = v.SetWriteBuffer(4 * 1024 * 1024)
	}
}

// tunedListener wraps a net.Listener and calls TuneConn on every accepted conn.
type tunedListener struct{ net.Listener }

func (l tunedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	TuneConn(c)
	return c, nil
}

// WrapListener returns a net.Listener that automatically tunes every accepted
// TCP connection with TCP_NODELAY and 4 MiB socket buffers.
func WrapListener(ln net.Listener) net.Listener {
	return tunedListener{ln}
}
