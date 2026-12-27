// Package listenmgr manages multiple concurrent transport listeners for Burrow.
// It allows transport listeners to be added and removed at runtime, feeding all
// accepted connections into a single onConn callback.
package listenmgr

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/web"
)

type activeListener struct {
	info web.ListenerInfo
	t    transport.Transport
}

// Manager tracks active transport listeners and routes accepted connections to
// a single onConn callback. All methods are safe for concurrent use.
type Manager struct {
	ctx      context.Context
	tlsCfg   *tls.Config // base TLS (server cert only)
	onConn   func(net.Conn, string)
	mu       sync.Mutex
	listeners map[string]*activeListener

	cfgMu         sync.RWMutex
	certDir       string        // optional directory for lazy cleartext auth-token.bin setup
	mtlsCfg       *tls.Config   // nil until EnableMTLS is called
	tokenVerifier auth.Verifier // nil until EnableMTLS or cleartext listener setup
	tokenPath     string        // path to auth-token.bin for rotation
	// verifiers stores all active verifiers for token rotation support
	verifiers []auth.Verifier
	profile   transport.Profile
}

// New creates a Manager. tlsCfg is the TLS config for plain TLS listeners
// (no client auth). Call EnableMTLS to lazily activate mutual TLS when a
// payload is first generated. onConn is called for every accepted connection.
func New(ctx context.Context, tlsCfg *tls.Config, onConn func(net.Conn, string)) *Manager {
	return &Manager{
		ctx:       ctx,
		tlsCfg:    tlsCfg,
		onConn:    onConn,
		listeners: make(map[string]*activeListener),
	}
}

// SetCertDir configures the certificate/token directory used to lazily
// initialize auth-token.bin when an encrypted cleartext listener (DNS/DoH/ICMP)
// is started. It performs no filesystem I/O until such a listener is added,
// keeping TLS-only deployments independent of the token store.
func (m *Manager) SetCertDir(dir string) {
	m.cfgMu.Lock()
	m.certDir = dir
	m.cfgMu.Unlock()
}

// SetProfile configures a transport profile (e.g. HTTPPath) applied to
// listeners whose transport implements transport.ProfileSetter.
func (m *Manager) SetProfile(p transport.Profile) {
	m.cfgMu.Lock()
	m.profile = p
	m.cfgMu.Unlock()
}

// ServerTLSConfig returns the active server TLS config (mTLS if enabled,
// otherwise base TLS, or nil when running with --no-tls).
func (m *Manager) ServerTLSConfig() *tls.Config {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	if m.mtlsCfg != nil {
		return m.mtlsCfg
	}
	return m.tlsCfg
}

// SetTokenVerifier configures the app-layer token verifier for DNS/DoH/ICMP
// transports without enabling mutual TLS on TLS listeners. Subsequent calls
// retain up to 2 active verifiers for rotation support.
func (m *Manager) SetTokenVerifier(tokenVerifier auth.Verifier, tokenPath string) {
	if tokenVerifier == nil {
		return
	}
	m.cfgMu.Lock()
	m.addTokenVerifierLocked(tokenVerifier, tokenPath)
	m.cfgMu.Unlock()
}

func (m *Manager) addTokenVerifierLocked(tokenVerifier auth.Verifier, tokenPath string) {
	if tokenPath != "" {
		m.tokenPath = tokenPath
		if records, err := auth.LoadTokenRecords(tokenPath); err == nil {
			if authoritative, cvErr := auth.NewExpiringMultiChallengeVerifier(records); cvErr == nil {
				tokenVerifier = authoritative
			}
		}
	}
	if tokenVerifier == nil {
		return
	}
	m.installVerifierLocked(tokenVerifier)
}

func (m *Manager) installVerifierLocked(tokenVerifier auth.Verifier) {
	m.tokenVerifier = tokenVerifier
	// Add to verifiers list for rotation support, capped at 2 entries
	// (previous + current) to prevent unbounded memory growth.
	if len(m.verifiers) < 2 {
		m.verifiers = append(m.verifiers, tokenVerifier)
	} else {
		// Evict oldest entry [0] and keep newest at [1].
		m.verifiers[0] = m.verifiers[1]
		m.verifiers[1] = tokenVerifier
	}
}

// ensureCleartextTokenVerifier initializes the expiring challenge verifier from
// m.certDir/auth-token.bin before an encrypted DNS, DoH, or ICMP listener binds.
func (m *Manager) ensureCleartextTokenVerifier() error {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	if m.tokenVerifier != nil || m.tlsCfg == nil || m.certDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.certDir, 0700); err != nil {
		return fmt.Errorf("create cert directory %s: %w", m.certDir, err)
	}
	tokenPath := filepath.Join(m.certDir, "auth-token.bin")
	records, err := auth.LoadOrGenerateTokenRecords(tokenPath)
	if err != nil {
		return fmt.Errorf("load/generate auth token: %w", err)
	}
	cv, err := auth.NewExpiringMultiChallengeVerifier(records)
	if err != nil {
		return fmt.Errorf("create challenge verifier: %w", err)
	}
	m.tokenPath = tokenPath
	m.installVerifierLocked(cv)
	return nil
}

// EnableMTLS activates mutual TLS using the provided CA bundle and sets the
// app-layer token verifier for DNS/DoH/ICMP transports. Idempotent — safe to call
// on every payload generation; subsequent calls ADD to the verifier list for
// rotation support (capped at 2 entries to prevent unbounded growth).
// tokenPath is the path to auth-token.bin for rotation.
func (m *Manager) EnableMTLS(ca *certgen.CABundle, tokenVerifier auth.Verifier, tokenPath string) {
	var mtlsCfg *tls.Config
	if m.tlsCfg != nil && ca != nil {
		mtlsCfg = m.tlsCfg.Clone()
		mtlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		mtlsCfg.ClientCAs = ca.Pool()
	}

	m.cfgMu.Lock()
	if mtlsCfg != nil {
		m.mtlsCfg = mtlsCfg
	}
	if tokenVerifier != nil {
		m.addTokenVerifierLocked(tokenVerifier, tokenPath)
	}
	m.cfgMu.Unlock()
}

// GetVerifier returns the appropriate auth.Verifier for the given transport.
// TLS transports use NullVerifier (client cert auth at TLS layer).
// DNS/DoH/ICMP return a verifier that accepts ANY active token (for rotation support).
func (m *Manager) GetVerifier(transportName string) auth.Verifier {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	if m.tokenVerifier == nil {
		return auth.NullVerifier{}
	}
	switch transportName {
	case "dns", "doh", "icmp":
		if len(m.verifiers) == 1 {
			return m.verifiers[0]
		}
		// Multiple verifiers active (rotation) — return the primary one
		// The actual multi-token verification is handled by the verifier itself
		return m.verifiers[len(m.verifiers)-1]
	default:
		return auth.NullVerifier{}
	}
}

// AddListener starts a new transport listener and returns its descriptor.
// useTLS enables TLS; mtls further requires client certificate authentication
// (only effective after EnableMTLS has been called — falls back to plain TLS).
func (m *Manager) AddListener(transportName, addr string, useTLS, mtls bool) (web.ListenerInfo, error) {
	newT, ok := transport.Registry[transportName]
	if !ok {
		return web.ListenerInfo{}, fmt.Errorf("unknown transport: %s", transportName)
	}

	// DNS and ICMP use automatic E2E crypto (not TLS); QUIC always requires TLS.
	switch transportName {
	case "dns", "icmp":
		useTLS = false
		mtls = false
	case "quic":
		useTLS = true
	}

	// Ensure authenticated E2E verifier is ready before any encrypted cleartext
	// listener (DNS/DoH/ICMP) starts accepting connections.
	if transportName == "dns" || transportName == "doh" || transportName == "icmp" {
		if err := m.ensureCleartextTokenVerifier(); err != nil {
			return web.ListenerInfo{}, err
		}
	}

	var cfg *tls.Config
	var usedMTLS bool
	if useTLS {
		if mtls {
			m.cfgMu.RLock()
			mCfg := m.mtlsCfg
			m.cfgMu.RUnlock()
			if mCfg != nil {
				cfg = mCfg
				usedMTLS = true
			} else {
				cfg = m.tlsCfg
			}
		} else {
			cfg = m.tlsCfg
		}
		if cfg == nil {
			return web.ListenerInfo{}, fmt.Errorf("TLS requested for %s listener on %s, but server has no TLS configuration (--no-tls)", transportName, addr)
		}
	}

	t := newT()
	if ps, ok := t.(transport.ProfileSetter); ok {
		m.cfgMu.RLock()
		prof := m.profile
		m.cfgMu.RUnlock()
		ps.SetProfile(prof)
	}
	if err := t.Listen(m.ctx, addr, cfg); err != nil {
		return web.ListenerInfo{}, fmt.Errorf("%s listen on %s: %w", transportName, addr, err)
	}

	id := genID()
	info := web.ListenerInfo{
		ID:        id,
		Transport: transportName,
		Addr:      t.Addr(),
		TLS:       useTLS,
		MTLS:      usedMTLS,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	al := &activeListener{info: info, t: t}

	m.mu.Lock()
	m.listeners[id] = al
	m.mu.Unlock()

	go m.acceptLoop(al)
	return info, nil
}

// RemoveListener stops the listener with the given ID.
func (m *Manager) RemoveListener(id string) error {
	m.mu.Lock()
	al, ok := m.listeners[id]
	if ok {
		delete(m.listeners, id)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("listener not found: %s", id)
	}
	return al.t.Close()
}

// ListListeners returns a deterministically sorted snapshot of all active listeners.
func (m *Manager) ListListeners() []web.ListenerInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]web.ListenerInfo, 0, len(m.listeners))
	for _, al := range m.listeners {
		out = append(out, al.info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RefreshListeners stops all active listeners and recreates them with the
// current mTLS configuration. This is called after EnableMTLS to upgrade
// existing plain-TLS listeners to mTLS. Preserves transport type and address.
// Forces mTLS=true for all TLS-enabled listeners when mTLS config is available.
func (m *Manager) RefreshListeners() error {
	// Snapshot current listeners under lock.
	m.mu.Lock()
	snapshot := make(map[string]web.ListenerInfo, len(m.listeners))
	for id, al := range m.listeners {
		snapshot[id] = al.info
	}
	// Stop all listeners while holding the lock.
	for id, al := range m.listeners {
		delete(m.listeners, id)
		_ = al.t.Close()
	}
	m.mu.Unlock()

	// Check if mTLS is now available — if so, force upgrade all TLS listeners.
	m.cfgMu.RLock()
	mtlsAvailable := m.mtlsCfg != nil
	m.cfgMu.RUnlock()

	// Recreate each listener with current mTLS config.
	var firstErr error
	for _, info := range snapshot {
		// Force mTLS=true for TLS listeners when mTLS config is available.
		// This upgrades plain-TLS listeners to mTLS after EnableMTLS.
		mtls := info.MTLS
		if info.TLS && mtlsAvailable && !mtls {
			mtls = true
		}
		_, err := m.AddListener(info.Transport, info.Addr, info.TLS, mtls)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CloseAll stops all active listeners.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.listeners))
	for id := range m.listeners {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.RemoveListener(id)
	}
}

func (m *Manager) acceptLoop(al *activeListener) {
	for {
		conn, err := al.t.Accept()
		if err != nil {
			if m.ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			_, still := m.listeners[al.info.ID]
			m.mu.Unlock()
			if !still {
				return
			}
			// Prevent CPU spin on repeated transient errors (EMFILE, ENFILE, etc.).
			time.Sleep(5 * time.Millisecond)
			continue
		}
		m.onConn(conn, al.info.Transport)
	}
}

func genID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "lis-" + hex.EncodeToString(b)
}

// RotateToken rotates the auth token, keeping the old one valid for gracePeriod.
// The new expiring verifier is built before the credential file is atomically
// updated so live admission and on-disk state remain coordinated on failure.
func (m *Manager) RotateToken(gracePeriod time.Duration) error {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()

	if m.tokenPath == "" {
		return fmt.Errorf("token path not set — mTLS not enabled")
	}

	var newCV *auth.MultiChallengeVerifier
	if _, err := auth.RotateTokenWithCommit(m.tokenPath, gracePeriod, func(records []auth.TokenRecord) error {
		var cvErr error
		newCV, cvErr = auth.NewExpiringMultiChallengeVerifier(records)
		if cvErr != nil {
			return fmt.Errorf("create multi-challenge verifier: %w", cvErr)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("rotate token: %w", err)
	}

	m.installVerifierLocked(newCV)
	return nil
}
