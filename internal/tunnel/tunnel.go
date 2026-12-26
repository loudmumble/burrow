// Package tunnel provides TCP port forwarding (local, remote) and reverse
// tunnel connections with keepalive, auto-reconnect, and graceful shutdown.
package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/mux"
	"github.com/loudmumble/burrow/internal/relay"
	"github.com/loudmumble/burrow/internal/transport"
)

// Direction indicates whether a tunnel forwards traffic locally or remotely.
type Direction int

const (
	Local  Direction = iota // listen locally, forward to remote
	Remote                  // listen remotely, forward to local
)

// Status represents tunnel lifecycle state.
type Status int

const (
	StatusPending Status = iota
	StatusActive
	StatusClosed
	StatusError
)

func (s Status) String() string {
	switch s {
	case StatusPending:
		return "pending"
	case StatusActive:
		return "active"
	case StatusClosed:
		return "closed"
	case StatusError:
		return "error"
	default:
		return "unknown"
	}
}

// Tunnel manages a single TCP port-forwarding tunnel (local or remote).
type Tunnel struct {
	ListenAddr string
	RemoteAddr string
	Dir        Direction
	Status     Status

	listener    net.Listener
	logger      *log.Logger
	dialTimeout time.Duration
	mu          sync.Mutex
	connWg      sync.WaitGroup
	conns       []net.Conn
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64
}

// NewTunnel creates a local-forward tunnel. Kept for backward compatibility with CLI.
func NewTunnel(lhost string, lport int, rhost string, rport int, protocol string) *Tunnel {
	return &Tunnel{
		ListenAddr:  fmt.Sprintf("%s:%d", lhost, lport),
		RemoteAddr:  fmt.Sprintf("%s:%d", rhost, rport),
		Dir:         Local,
		Status:      StatusPending,
		logger:      log.Default(),
		dialTimeout: 10 * time.Second,
	}
}

// NewLocalForward creates a tunnel that listens locally and forwards to remote.
func NewLocalForward(listen, remote string) *Tunnel {
	return &Tunnel{
		ListenAddr:  listen,
		RemoteAddr:  remote,
		Dir:         Local,
		Status:      StatusPending,
		logger:      log.Default(),
		dialTimeout: 10 * time.Second,
	}
}

// NewRemoteForward creates a tunnel that listens on the given address
// and forwards connections to the remote target.
func NewRemoteForward(listen, remote string) *Tunnel {
	return &Tunnel{
		ListenAddr:  listen,
		RemoteAddr:  remote,
		Dir:         Remote,
		Status:      StatusPending,
		logger:      log.Default(),
		dialTimeout: 10 * time.Second,
	}
}

// Start begins accepting connections on the listen address (non-blocking).
func (t *Tunnel) Start() error {
	return t.StartWithContext(context.Background())
}

// StartWithContext begins the tunnel with context-based lifecycle.
func (t *Tunnel) StartWithContext(ctx context.Context) error {
	network := transport.NetworkForAddr(t.ListenAddr, "tcp")
	ln, err := net.Listen(network, t.ListenAddr)
	if err != nil {
		t.Status = StatusError
		return fmt.Errorf("tunnel listen on %s: %w", t.ListenAddr, err)
	}

	t.mu.Lock()
	t.listener = ln
	t.Status = StatusActive
	t.mu.Unlock()

	t.logger.Printf("[tunnel] %s -> %s active", t.ListenAddr, t.RemoteAddr)

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	go t.acceptLoop(ctx)
	return nil
}

func (t *Tunnel) acceptLoop(ctx context.Context) {
	for {
		conn, err := t.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		transport.TuneConn(conn)

		t.connWg.Add(1)
		go func() {
			defer t.connWg.Done()
			t.handleConn(ctx, conn)
		}()
	}
}

func (t *Tunnel) handleConn(ctx context.Context, local net.Conn) {
	defer local.Close()

	relay.TuneConn(local)

	dialer := net.Dialer{Timeout: t.dialTimeout}
	network := transport.NetworkForAddr(t.RemoteAddr, "tcp")
	remote, err := dialer.DialContext(ctx, network, t.RemoteAddr)
	if err != nil {
		t.logger.Printf("[tunnel] dial %s failed: %v", t.RemoteAddr, err)
		return
	}
	defer remote.Close()

	relay.TuneConn(remote)

	t.mu.Lock()
	t.conns = append(t.conns, local, remote)
	t.mu.Unlock()

	relayConns(local, remote, &t.bytesIn, &t.bytesOut)

	t.mu.Lock()
	for i, c := range t.conns {
		if c == local || c == remote {
			t.conns[i] = nil
		}
	}
	w := 0
	for _, c := range t.conns {
		if c != nil {
			t.conns[w] = c
			w++
		}
	}
	t.conns = t.conns[:w]
	t.mu.Unlock()
}

// Stop closes the tunnel listener and all active connections.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	t.Status = StatusClosed
	ln := t.listener
	conns := append([]net.Conn{}, t.conns...)
	t.conns = nil
	t.mu.Unlock()

	if ln != nil {
		ln.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	t.connWg.Wait()
}

// Addr returns the actual listener address (useful when using port 0).
func (t *Tunnel) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.listener != nil {
		return t.listener.Addr().String()
	}
	return ""
}

// BytesTransferred returns (bytesIn, bytesOut).
func (t *Tunnel) BytesTransferred() (int64, int64) {
	return t.bytesIn.Load(), t.bytesOut.Load()
}

// ReverseConfig configures a reverse tunnel connector.
type ReverseConfig struct {
	AgentAddr             string
	LocalTarget           string
	TLSCertificate        tls.Certificate
	ControllerFingerprint string
	KeepaliveInterval     time.Duration
	BaseDelay             time.Duration
	MaxDelay              time.Duration
	MaxRetries            int
	Jitter                float64
	Logger                *log.Logger
}

// DefaultReverseConfig returns sensible defaults for reverse tunnels.
func DefaultReverseConfig() *ReverseConfig {
	return &ReverseConfig{
		KeepaliveInterval: 30 * time.Second,
		BaseDelay:         1 * time.Second,
		MaxDelay:          60 * time.Second,
		MaxRetries:        10,
		Jitter:            0.1,
	}
}

// ReverseTunnel connects outbound to an agent/controller and relays traffic.
// Implements keepalive heartbeats and exponential backoff reconnection.
type ReverseTunnel struct {
	config  *ReverseConfig
	logger  *log.Logger
	retries int
	mu      sync.Mutex
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	ln      net.Listener
}

// NewReverseTunnel creates a reverse tunnel (backward-compatible constructor).
func NewReverseTunnel(lhost string, lport int, thost string, tport int) *ReverseTunnel {
	cfg := DefaultReverseConfig()
	cfg.AgentAddr = fmt.Sprintf("%s:%d", lhost, lport)
	cfg.LocalTarget = fmt.Sprintf("%s:%d", thost, tport)
	return NewReverseTunnelWithConfig(cfg)
}

// NewReverseTunnelWithConfig creates a reverse tunnel with full configuration.
func NewReverseTunnelWithConfig(cfg *ReverseConfig) *ReverseTunnel {
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	return &ReverseTunnel{
		config: cfg,
		logger: logger,
	}
}

// Start begins the reverse tunnel listener (non-blocking).
func (rt *ReverseTunnel) Start() error {
	return rt.StartWithContext(context.Background())
}

// StartWithContext runs the reverse tunnel with context lifecycle.
// It listens on AgentAddr and forwards each connection to LocalTarget.
func (rt *ReverseTunnel) StartWithContext(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)

	network := transport.NetworkForAddr(rt.config.AgentAddr, "tcp")
	ln, err := net.Listen(network, rt.config.AgentAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("reverse tunnel listen: %w", err)
	}

	rt.mu.Lock()
	rt.cancel = cancel
	rt.ln = ln
	rt.mu.Unlock()

	rt.logger.Printf("[reverse] listening on %s, forwarding to %s", rt.config.AgentAddr, rt.config.LocalTarget)

	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		rt.acceptLoop(ctx, ln)
	}()

	return nil
}

func (rt *ReverseTunnel) acceptLoop(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		transport.TuneConn(conn)
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			rt.handleIncoming(ctx, conn)
		}()
	}
}

func (rt *ReverseTunnel) handleIncoming(ctx context.Context, incoming net.Conn) {
	defer incoming.Close()

	relay.TuneConn(incoming)

	network := transport.NetworkForAddr(rt.config.LocalTarget, "tcp")
	target, err := net.DialTimeout(network, rt.config.LocalTarget, 10*time.Second)
	if err != nil {
		rt.logger.Printf("[reverse] dial %s failed: %v", rt.config.LocalTarget, err)
		return
	}
	defer target.Close()

	relay.TuneConn(target)

	var bytesIn, bytesOut atomic.Int64
	relayConns(incoming, target, &bytesIn, &bytesOut)
}

// ConnectOutbound initiates a reverse yamux-multiplexed connection to a remote
// ReverseController with keepalive and exponential-backoff reconnection.
// Each yamux stream opened by the controller is forwarded to LocalTarget.
func (rt *ReverseTunnel) ConnectOutbound(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	rt.mu.Lock()
	rt.cancel = cancel
	rt.mu.Unlock()
	defer cancel()

	tlsConfig, err := rt.controllerTLSConfig()
	if err != nil {
		return err
	}

	for attempt := 0; attempt <= rt.config.MaxRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		conn, err := rt.dialController(ctx, tlsConfig)
		if err != nil {
			delay := rt.backoffDelay(attempt)
			rt.logger.Printf("[reverse] connect attempt %d/%d to %s failed: %v (retry in %v)",
				attempt+1, rt.config.MaxRetries, rt.config.AgentAddr, err, delay)

			select {
			case <-time.After(delay):
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		rt.logger.Printf("[reverse] authenticated connection to %s (forwarding to %s)", rt.config.AgentAddr, rt.config.LocalTarget)
		rt.mu.Lock()
		rt.retries = 0
		rt.mu.Unlock()

		// Run yamux-multiplexed reverse stream forwarding until disconnect.
		err = rt.serveYamux(ctx, conn)
		conn.Close()

		if ctx.Err() != nil {
			return nil
		}

		rt.logger.Printf("[reverse] connection lost: %v, reconnecting...", err)
		attempt = -1
	}

	return fmt.Errorf("max retries (%d) exceeded connecting to %s", rt.config.MaxRetries, rt.config.AgentAddr)
}

const reverseTLSHandshakeTimeout = 10 * time.Second

func (rt *ReverseTunnel) controllerTLSConfig() (*tls.Config, error) {
	if len(rt.config.TLSCertificate.Certificate) == 0 || rt.config.TLSCertificate.PrivateKey == nil {
		return nil, errors.New("reverse tunnel requires a client TLS certificate and private key")
	}

	fingerprint, err := normalizeSHA256Fingerprint(rt.config.ControllerFingerprint)
	if err != nil {
		return nil, fmt.Errorf("reverse tunnel controller fingerprint: %w", err)
	}

	tlsConfig := certgen.TLSConfig(rt.config.TLSCertificate, fingerprint)
	tlsConfig.MinVersion = tls.VersionTLS12
	return tlsConfig, nil
}

func (rt *ReverseTunnel) dialController(ctx context.Context, tlsConfig *tls.Config) (net.Conn, error) {
	network := transport.NetworkForAddr(rt.config.AgentAddr, "tcp")
	dialer := net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(ctx, network, rt.config.AgentAddr)
	if err != nil {
		return nil, err
	}
	transport.TuneConn(rawConn)

	tlsConn := tls.Client(rawConn, tlsConfig)
	handshakeCtx, cancel := context.WithTimeout(ctx, reverseTLSHandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("mutual TLS handshake: %w", err)
	}
	return tlsConn, nil
}

func normalizeSHA256Fingerprint(fingerprint string) (string, error) {
	compact := strings.ReplaceAll(strings.TrimSpace(fingerprint), ":", "")
	decoded, err := hex.DecodeString(compact)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("must be a full 32-byte SHA-256 certificate fingerprint")
	}

	encoded := strings.ToUpper(hex.EncodeToString(decoded))
	parts := make([]string, 0, 32)
	for i := 0; i < len(encoded); i += 2 {
		parts = append(parts, encoded[i:i+2])
	}
	return strings.Join(parts, ":"), nil
}

func (rt *ReverseTunnel) serveYamux(ctx context.Context, conn net.Conn) error {
	sess, err := mux.NewServerSession(conn)
	if err != nil {
		return fmt.Errorf("yamux server session: %w", err)
	}
	defer sess.Close()

	go func() {
		<-ctx.Done()
		sess.Close()
	}()

	for {
		stream, err := sess.Accept()
		if err != nil {
			return err
		}
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			rt.handleIncoming(ctx, stream)
		}()
	}
}

// ReverseController accepts an outbound yamux connection from a ReverseTunnel
// on ControlAddr and forwards connections arriving on PublicAddr over yamux
// streams to the remote side's LocalTarget.
type ReverseController struct {
	ControlAddr string
	PublicAddr  string
	Logger      *log.Logger

	mu                sync.Mutex
	ctrlLn            net.Listener
	pubLn             net.Listener
	activeSes         *mux.Session
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	tlsCertificate    tls.Certificate
	clientCAs         *x509.CertPool
	clientFingerprint string
	stopped           bool
}

// NewReverseController creates a controller pairing ControlAddr (agent dial-in)
// with PublicAddr (local port exposed to operator tools).
func NewReverseController(controlAddr, publicAddr string) *ReverseController {
	return &ReverseController{
		ControlAddr: controlAddr,
		PublicAddr:  publicAddr,
		Logger:      log.Default(),
	}
}

// NewReverseControllerWithTLS creates a controller that authenticates the
// expected control peer with a pinned, client-CA-signed certificate before yamux.
func NewReverseControllerWithTLS(controlAddr, publicAddr string, certificate tls.Certificate, clientCAs *x509.CertPool, clientFingerprint string) *ReverseController {
	rc := NewReverseController(controlAddr, publicAddr)
	rc.tlsCertificate = certificate
	rc.clientCAs = clientCAs
	rc.clientFingerprint = clientFingerprint
	return rc
}

// StartWithContext listens on ControlAddr and PublicAddr. Non-blocking.
func (rc *ReverseController) StartWithContext(ctx context.Context) error {
	tlsConfig, err := rc.controlTLSConfig()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)

	ctrlNet := transport.NetworkForAddr(rc.ControlAddr, "tcp")
	rawCtrlLn, err := net.Listen(ctrlNet, rc.ControlAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("reverse controller control listen: %w", err)
	}
	ctrlLn := tls.NewListener(rawCtrlLn, tlsConfig)

	pubNet := transport.NetworkForAddr(rc.PublicAddr, "tcp")
	pubLn, err := net.Listen(pubNet, rc.PublicAddr)
	if err != nil {
		ctrlLn.Close()
		cancel()
		return fmt.Errorf("reverse controller public listen: %w", err)
	}

	rc.mu.Lock()
	rc.cancel = cancel
	rc.ctrlLn = ctrlLn
	rc.pubLn = pubLn
	rc.stopped = false
	rc.mu.Unlock()

	go func() {
		<-ctx.Done()
		ctrlLn.Close()
		pubLn.Close()
	}()

	rc.wg.Add(2)
	go func() {
		defer rc.wg.Done()
		rc.acceptControlLoop(ctx, ctrlLn)
	}()
	go func() {
		defer rc.wg.Done()
		rc.acceptPublicLoop(ctx, pubLn)
	}()
	return nil
}

func (rc *ReverseController) controlTLSConfig() (*tls.Config, error) {
	if len(rc.tlsCertificate.Certificate) == 0 || rc.tlsCertificate.PrivateKey == nil {
		return nil, errors.New("reverse controller requires a TLS certificate and private key")
	}
	if rc.clientCAs == nil || len(rc.clientCAs.Subjects()) == 0 {
		return nil, errors.New("reverse controller requires a non-empty trusted client CA pool")
	}
	clientFingerprint, err := normalizeSHA256Fingerprint(rc.clientFingerprint)
	if err != nil {
		return nil, fmt.Errorf("reverse controller client fingerprint: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{rc.tlsCertificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    rc.clientCAs,
		MinVersion:   tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("reverse controller client did not present a certificate")
			}
			actual := certgen.Fingerprint(state.PeerCertificates[0])
			if actual != clientFingerprint {
				return fmt.Errorf("reverse controller client certificate fingerprint mismatch: expected %s, got %s", clientFingerprint, actual)
			}
			return nil
		},
	}, nil
}

func (rc *ReverseController) acceptControlLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		rc.wg.Add(1)
		go func() {
			defer rc.wg.Done()
			rc.authenticateControl(ctx, conn)
		}()
	}
}

func (rc *ReverseController) authenticateControl(ctx context.Context, conn net.Conn) {
	transport.TuneConn(conn)
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		rc.Logger.Printf("[reverse-ctrl] rejected non-TLS control connection from %s", conn.RemoteAddr())
		return
	}

	handshakeCtx, cancel := context.WithTimeout(ctx, reverseTLSHandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		conn.Close()
		rc.Logger.Printf("[reverse-ctrl] rejected unauthenticated control connection from %s: %v", conn.RemoteAddr(), err)
		return
	}
	if len(tlsConn.ConnectionState().VerifiedChains) == 0 {
		conn.Close()
		rc.Logger.Printf("[reverse-ctrl] rejected unverified control connection from %s", conn.RemoteAddr())
		return
	}

	sess, err := mux.NewClientSession(conn)
	if err != nil {
		conn.Close()
		return
	}

	rc.mu.Lock()
	if rc.stopped || ctx.Err() != nil {
		rc.mu.Unlock()
		sess.Close()
		return
	}
	if rc.activeSes != nil {
		rc.activeSes.Close()
	}
	rc.activeSes = sess
	rc.mu.Unlock()
	rc.Logger.Printf("[reverse-ctrl] authenticated reverse tunnel connected from %s", conn.RemoteAddr())
}

func (rc *ReverseController) acceptPublicLoop(ctx context.Context, ln net.Listener) {
	for {
		local, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		transport.TuneConn(local)

		rc.mu.Lock()
		sess := rc.activeSes
		rc.mu.Unlock()
		if sess == nil || sess.IsClosed() {
			local.Close()
			continue
		}

		stream, err := sess.Open()
		if err != nil {
			local.Close()
			continue
		}

		rc.wg.Add(1)
		go func() {
			defer rc.wg.Done()
			defer local.Close()
			defer stream.Close()
			var bIn, bOut atomic.Int64
			relayConns(local, stream, &bIn, &bOut)
		}()
	}
}

// ControlListenAddr returns the bound control address.
func (rc *ReverseController) ControlListenAddr() string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.ctrlLn != nil {
		return rc.ctrlLn.Addr().String()
	}
	return ""
}

// PublicListenAddr returns the bound public forwarding address.
func (rc *ReverseController) PublicListenAddr() string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.pubLn != nil {
		return rc.pubLn.Addr().String()
	}
	return ""
}

// Stop shuts down the controller and waits for active streams to finish.
func (rc *ReverseController) Stop() {
	rc.mu.Lock()
	rc.stopped = true
	cancel := rc.cancel
	ctrlLn := rc.ctrlLn
	pubLn := rc.pubLn
	sess := rc.activeSes
	rc.activeSes = nil
	rc.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ctrlLn != nil {
		ctrlLn.Close()
	}
	if pubLn != nil {
		pubLn.Close()
	}
	if sess != nil {
		sess.Close()
	}
	rc.wg.Wait()
}

func (rt *ReverseTunnel) backoffDelay(attempt int) time.Duration {
	delay := float64(rt.config.BaseDelay) * math.Pow(2, float64(attempt))
	if delay > float64(rt.config.MaxDelay) {
		delay = float64(rt.config.MaxDelay)
	}
	// Add jitter
	jitter := delay * rt.config.Jitter * (rand.Float64()*2 - 1)
	return time.Duration(delay + jitter)
}

// Stop shuts down the reverse tunnel.
func (rt *ReverseTunnel) Stop() {
	rt.mu.Lock()
	cancel := rt.cancel
	ln := rt.ln
	rt.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		ln.Close()
	}
	rt.wg.Wait()
}

// Addr returns the listener address if listening, or empty string.
func (rt *ReverseTunnel) Addr() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.ln != nil {
		return rt.ln.Addr().String()
	}
	return ""
}

// relay performs bidirectional copy between two connections using the
// centralized 256KB pooled buffer with writeOnly wrapper.
func relayConns(a, b net.Conn, bytesAB, bytesBA *atomic.Int64) {
	done := make(chan struct{}, 2)

	cp := func(dst, src net.Conn, counter *atomic.Int64) {
		defer func() { done <- struct{}{} }()
		cw := relay.CountingWriter{Target: dst, Added: func(n int64) {
			if counter != nil {
				counter.Add(n)
			}
		}}
		relay.CopyBuffered(cw, src)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}

	}

	go cp(b, a, bytesAB)
	go cp(a, b, bytesBA)

	<-done
	time.Sleep(50 * time.Millisecond)
	a.Close()
	b.Close()
	<-done

}
