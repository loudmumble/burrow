// Package session provides agent session management for the Burrow proxy server.
//
// Manager tracks connected agents, their tunnels, routes, and implements
// web.SessionProvider for the WebUI dashboard.
package session

import (
	"context"
	crypto_ed25519 "crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/discovery"
	"github.com/loudmumble/burrow/internal/mux"
	"github.com/loudmumble/burrow/internal/netstack"
	"github.com/loudmumble/burrow/internal/protocol"
	"github.com/loudmumble/burrow/internal/proxy"
	"github.com/loudmumble/burrow/internal/relay"
	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/tun"
	"github.com/loudmumble/burrow/internal/web"
)

// Info holds metadata about a connected agent session.
type Info struct {
	ID        string    `json:"id"`
	Hostname  string    `json:"hostname"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch,omitempty"`
	IPs       []string  `json:"ips"`
	PID       int       `json:"pid"`
	Remote    string    `json:"remote"`
	CreatedAt time.Time `json:"created_at"`
	Active    bool      `json:"active"`
	Transport string    `json:"transport"`
	Version   string    `json:"version"`
	NumCPU          int       `json:"num_cpu,omitempty"`
	Debugged        bool      `json:"debugged,omitempty"`
	ParentSessionID string    `json:"parent_session_id,omitempty"`
	CredentialID    string    `json:"-"` // identity derived from a TLS-verified client certificate
}

// Identity returns the credential-bound reconnect key. Hostname is deliberately
// excluded because it is self-asserted agent metadata. Including ParentSessionID
// keeps chained sessions scoped to the relay connection that authenticated them.
func (i *Info) Identity() string {
	if i.CredentialID == "" {
		return ""
	}
	id := i.CredentialID
	if i.ParentSessionID != "" {
		id += "|p:" + i.ParentSessionID
	}
	return id
}

// AgentConn holds the mux session and control stream for a connected agent.
type AgentConn struct {
	Info    *Info
	Mux     *mux.Session
	Ctrl    net.Conn
	tunnels map[string]*web.TunnelInfo
	routes  map[string]*web.RouteInfo
	mu      sync.RWMutex
	writeMu sync.Mutex

	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	// Per-tunnel byte counters keyed by tunnel ID.
	// Separate from the TunnelInfo DTO so they can be incremented
	// lock-free from relay goroutines and merged into TunnelInfo on read.
	tunnelBytesIn  map[string]*atomic.Int64
	tunnelBytesOut map[string]*atomic.Int64

	tunWasActive    bool              // TUN was active at some point this session (for auto-restore)
	tunReady        chan error        // signaled by HandleTunAck when agent confirms TUN mode
	exclusionRoutes map[string]string // /24 CIDR → /32 host route added to preserve management access

	tapStream net.Conn // yamux data stream for TAP frames
	tapActive bool
	tapReady  chan error // signaled when TAP data stream is ready

	socksServer     *proxy.SOCKS5
	socksCancel     context.CancelFunc
	socksReady      chan error
	socksRequestID  string
	rsocksAddr      string // agent-side reverse SOCKS5 listen address, empty if not active
	rsocksGen       uint64 // incremented on every reverse SOCKS5 activation/deactivation
	execResults           map[string]chan *protocol.ExecResponsePayload
	downloadResults       map[string]chan *protocol.FileDownloadResponsePayload
	uploadResults         map[string]chan *protocol.FileUploadResponsePayload
	chunkedUploadResults  map[string]chan *protocol.FileUploadCompletePayload

	lastPingSent atomic.Value // time.Time
	rtt          atomic.Int64 // microseconds
}

// Manager tracks all active agent sessions.
// PrevTunnelConfig holds the configuration needed to restore a tunnel on reconnect.
type PrevTunnelConfig struct {
	Direction  string
	ListenAddr string
	RemoteAddr string
	Protocol   string
}

// PrevSessionState stores session configuration for auto-restore on agent reconnect.
type PrevSessionState struct {
	Tunnels   []PrevTunnelConfig
	Routes    []string
	TapAddr   string // empty if TAP wasn't active
	SocksAddr string // empty if SOCKS5 wasn't active
	SocksUser string
	SocksPass string
}

type Manager struct {
	sessions   map[string]*AgentConn
	mu         sync.RWMutex
	events     atomic.Pointer[web.EventBus]
	log        io.Writer // informational output (routes to serverLog)
	errLog     io.Writer // error output (routes to serverErrLog)
	tunIface   *tun.Interface
	tunSession string           // which session owns TUN
	tunCancel  context.CancelFunc
	tunPrevIdentity string
	tunPrevRoutes   []string
	tapIface        *tun.TAPInterface
	tapSession      string // which session owns TAP
	tapCancel       context.CancelFunc
	tapAddr         string                         // assigned TAP IP (e.g. "10.10.10.200/24")
	labels          map[string]string              // session ID -> user label
	prevStates      map[string]*PrevSessionState   // verified credential identity -> reconnect state
	scanResults     map[string][]*discovery.Target // session ID -> scan results
	hostNotes       map[string]string              // "ip" -> user note

	// Ed25519 keypair for signing agent upgrades.
	upgradePrivKey crypto_ed25519.PrivateKey
	upgradePubKey  []byte

	// Issue 7: Session timeout
	sessionTimeout time.Duration
	lastActivity   map[string]time.Time // session ID -> last activity time

	// Issue 8: Audit logging
	auditLogger *AuditLogger
}

// NewManager creates a new session manager.
func NewManager() *Manager {
	return &Manager{
		sessions:       make(map[string]*AgentConn),
		prevStates:     make(map[string]*PrevSessionState),
		labels:         make(map[string]string),
		scanResults:    make(map[string][]*discovery.Target),
		hostNotes:      make(map[string]string),
		lastActivity:   make(map[string]time.Time),
		sessionTimeout: DefaultSessionTimeout,
		log:            os.Stdout,
		errLog:         os.Stderr,
	}
}

// SetSessionTimeout sets the session inactivity timeout. 0 disables timeouts.
func (m *Manager) SetSessionTimeout(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionTimeout = d
}

// SetAuditLogger sets the audit logger for the session manager.
func (m *Manager) SetAuditLogger(a *AuditLogger) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditLogger = a
}

// RecordActivity records the last activity time for a session.
// Called on every control message received/sent to prevent session timeout
// from killing active sessions.
func (m *Manager) RecordActivity(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionTimeout > 0 {
		m.lastActivity[sessionID] = time.Now()
	}
}

// auditLog logs an audit entry if an audit logger is configured.
func (m *Manager) auditLog(sessionID, action, details string, success bool) {
	if m.auditLogger != nil {
		m.auditLogger.Log(AuditEntry{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			SessionID: sessionID,
			Action:    action,
			Details:   details,
			Success:   success,
		})
	}
}

// cleanupExpiredSessions removes sessions that have been inactive for longer than sessionTimeout.
// Call this periodically (e.g., every 5 minutes).
func (m *Manager) CleanupExpiredSessions() []string {
	if m.sessionTimeout <= 0 {
		return nil
	}

	m.mu.Lock()
	var expired []string
	var toClose []*AgentConn
	now := time.Now()
	for id, sess := range m.sessions {
		last, ok := m.lastActivity[id]
		if !ok || now.Sub(last) > m.sessionTimeout {
			expired = append(expired, id)
			toClose = append(toClose, sess)
			delete(m.sessions, id)
			delete(m.lastActivity, id)
			m.auditLog(id, "session_expired", "inactive for "+m.sessionTimeout.String(), true)
		}
	}
	m.mu.Unlock()

	// Close mux sessions outside the lock to avoid deadlocking goroutines that
	// call getConn (which takes m.mu.RLock) during stream teardown.
	for _, sess := range toClose {
		sess.Mux.Close() //nolint:errcheck
	}
	return expired
}

// SetLogWriters sets the writers for informational and error output. Call before
// accepting sessions so that TUN route messages go through the same channel as
// the rest of the server log rather than writing directly to stderr.
func (m *Manager) SetLogWriters(log, errLog io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.log = log
	m.errLog = errLog
}

// SetEventBus attaches an EventBus to the manager for real-time event publishing.
func (m *Manager) SetEventBus(eb *web.EventBus) {
	m.events.Store(eb)
}

// GetEventBus returns the EventBus attached to this manager, or nil.
func (m *Manager) GetEventBus() *web.EventBus {
	return m.events.Load()
}

// publishEvent publishes an event if an EventBus is attached.
func (m *Manager) publishEvent(evtType web.EventType, data interface{}) {
	if eb := m.events.Load(); eb != nil {
		eb.Publish(web.Event{Type: evtType, Data: data})
	}
}

// Shutdown cleanly tears down all TUN and TAP state. Call on server exit.
func (m *Manager) Shutdown() {
	m.mu.RLock()
	tunSid := m.tunSession
	tapSid := m.tapSession
	m.mu.RUnlock()
	if tunSid != "" {
		_ = m.StopTun(tunSid)
	}
	if tapSid != "" {
		_ = m.StopTap(tapSid)
	}
}

// List returns all active sessions.
func (m *Manager) List() []*Info {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]*Info, 0, len(m.sessions))
	for _, ac := range m.sessions {
		result = append(result, ac.Info)
	}
	return result
}

// Get returns a session by ID, or nil if not found.
func (m *Manager) Get(id string) *Info {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if ac, ok := m.sessions[id]; ok {
		return ac.Info
	}
	return nil
}

// Add registers a new session without a mux connection.
func (m *Manager) Add(info *Info) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[info.ID] = &AgentConn{
		Info:            info,
		tunnels:         make(map[string]*web.TunnelInfo),
		routes:          make(map[string]*web.RouteInfo),
		exclusionRoutes: make(map[string]string),
		tunnelBytesIn:   make(map[string]*atomic.Int64),
		tunnelBytesOut:  make(map[string]*atomic.Int64),
		execResults:     make(map[string]chan *protocol.ExecResponsePayload),
		downloadResults: make(map[string]chan *protocol.FileDownloadResponsePayload),
		uploadResults:   make(map[string]chan *protocol.FileUploadResponsePayload),
	}
}

// AddConn registers a new session with its mux session and control stream.
func (m *Manager) AddConn(info *Info, muxSess *mux.Session, ctrl net.Conn) {
	m.mu.Lock()
	m.sessions[info.ID] = &AgentConn{
		Info:            info,
		Mux:             muxSess,
		Ctrl:            ctrl,
		tunnels:         make(map[string]*web.TunnelInfo),
		routes:          make(map[string]*web.RouteInfo),
		exclusionRoutes: make(map[string]string),
		tunnelBytesIn:   make(map[string]*atomic.Int64),
		tunnelBytesOut:  make(map[string]*atomic.Int64),
		execResults:     make(map[string]chan *protocol.ExecResponsePayload),
		downloadResults: make(map[string]chan *protocol.FileDownloadResponsePayload),
		uploadResults:   make(map[string]chan *protocol.FileUploadResponsePayload),
	}
	// Initialize activity timestamp so sessions aren't immediately expired
	// by CleanupExpiredSessions (which checks lastActivity but nothing
	// previously populated it).
	m.lastActivity[info.ID] = time.Now()
	m.mu.Unlock()
	m.publishEvent(web.EventSessionConnect, map[string]string{"id": info.ID, "hostname": info.Hostname})
	m.auditLog(info.ID, "session_connect", fmt.Sprintf("hostname=%s, transport=%s", info.Hostname, info.Transport), true)
}

// Remove deletes a session by ID. If TUN is active on this session, it is stopped first.
// Tunnel, route, and TAP configurations are saved for auto-restore on agent reconnect.
func (m *Manager) Remove(id string) {
	// If this session owns TUN, save state for auto-restore and stop it.
	m.mu.RLock()
	ownsTun := m.tunSession == id && m.tunIface != nil
	ac := m.sessions[id]
	m.mu.RUnlock()
	if ownsTun && ac != nil {
		// Save identity-bound routes for TUN auto-restore on reconnect.
		ac.mu.RLock()
		prevRoutes := make([]string, 0, len(ac.routes))
		for cidr := range ac.routes {
			prevRoutes = append(prevRoutes, cidr)
		}
		ac.mu.RUnlock()
		if identity := ac.Info.Identity(); identity != "" {
			m.mu.Lock()
			m.tunPrevIdentity = identity
			m.tunPrevRoutes = prevRoutes
			m.mu.Unlock()
		}
		_ = m.StopTun(id) // best-effort cleanup
	} else if ownsTun {
		_ = m.StopTun(id)
	} else if ac != nil {
		// TUN was active this session but already stopped (e.g. relay timeout) —
		// still save state so it auto-restores when the agent reconnects.
		ac.mu.RLock()
		wasActive := ac.tunWasActive
		prevRoutes := make([]string, 0, len(ac.routes))
		for cidr := range ac.routes {
			prevRoutes = append(prevRoutes, cidr)
		}
		ac.mu.RUnlock()
		if identity := ac.Info.Identity(); wasActive && identity != "" {
			m.mu.Lock()
			if m.tunPrevIdentity == "" {
				m.tunPrevIdentity = identity
				m.tunPrevRoutes = prevRoutes
			}
			m.mu.Unlock()
		}
	}

	// Save TAP address for auto-restore.
	m.mu.RLock()
	ownsTap := m.tapSession == id && m.tapIface != nil
	tapAddr := m.tapAddr
	m.mu.RUnlock()
	if ownsTap {
		_ = m.StopTap(id)
	}

	// Save tunnel/route/TAP/SOCKS5 config for auto-restore on reconnect.
	if ac != nil {
		ac.mu.RLock()
		var prevTunnels []PrevTunnelConfig
		for _, t := range ac.tunnels {
			prevTunnels = append(prevTunnels, PrevTunnelConfig{
				Direction:  t.Direction,
				ListenAddr: t.ListenAddr,
				RemoteAddr: t.RemoteAddr,
				Protocol:   t.Protocol,
			})
		}
		var prevRoutes []string
		for cidr := range ac.routes {
			prevRoutes = append(prevRoutes, cidr)
		}

		var socksAddr, socksUser, socksPass string
		if ac.socksServer != nil {
			socksAddr = ac.socksServer.Addr()
			socksUser = ac.socksServer.Username()
			socksPass = ac.socksServer.Password()
		}
		ac.mu.RUnlock()

		identity := ac.Info.Identity()
		if identity != "" && (len(prevTunnels) > 0 || len(prevRoutes) > 0 || (ownsTap && tapAddr != "") || socksAddr != "") {
			state := &PrevSessionState{
				Tunnels:   prevTunnels,
				Routes:    prevRoutes,
				SocksAddr: socksAddr,
				SocksUser: socksUser,
				SocksPass: socksPass,
			}
			if ownsTap {
				state.TapAddr = tapAddr
			}
			m.mu.Lock()
			m.prevStates[identity] = state
			m.mu.Unlock()
		}
	}

	// Clean up SOCKS5 proxy if active.
	if ac != nil {
		ac.mu.Lock()
		socksSrv := ac.socksServer
		socksCancel := ac.socksCancel
		ac.socksServer = nil
		ac.socksCancel = nil
		ac.mu.Unlock()
		if socksCancel != nil {
			socksCancel()
		}
		if socksSrv != nil {
			socksSrv.Stop()
		}

		// Best-effort close active tunnels — send TunnelClose for each.
		ac.mu.RLock()
		tunnelIDs := make([]string, 0, len(ac.tunnels))
		for tid, t := range ac.tunnels {
			if t.Active {
				tunnelIDs = append(tunnelIDs, tid)
			}
		}
		ac.mu.RUnlock()
		for _, tid := range tunnelIDs {
			if ac.Ctrl != nil {
				closeMsg := protocol.EncodeTunnelClose(tid)
				ac.writeMu.Lock()
				_ = ac.writeCtrlMsg(closeMsg) // best-effort
				ac.writeMu.Unlock()
			}
		}

		// Close pending result channels so blocked goroutines unblock immediately
		// instead of waiting for their full timeout.
		ac.mu.Lock()
		for k, ch := range ac.execResults {
			close(ch)
			delete(ac.execResults, k)
		}
		for k, ch := range ac.downloadResults {
			close(ch)
			delete(ac.downloadResults, k)
		}
		for k, ch := range ac.uploadResults {
			close(ch)
			delete(ac.uploadResults, k)
		}
		for k, ch := range ac.chunkedUploadResults {
			close(ch)
			delete(ac.chunkedUploadResults, k)
		}
		ac.mu.Unlock()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	delete(m.lastActivity, id)
	m.publishEvent(web.EventSessionDisconnect, map[string]string{"id": id})
	m.auditLog(id, "session_disconnect", "reason=normal", true)
}

// WasTunActive returns whether TUN was active for the verified credential
// identity before its session was removed.
func (m *Manager) WasTunActive(identity string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return identity != "" && m.tunPrevIdentity == identity
}

// ClearTunPrev clears the saved TUN auto-restore state.
func (m *Manager) ClearTunPrev() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tunPrevIdentity = ""
	m.tunPrevRoutes = nil
}

// TunPrevRoutes returns a copy of the saved routes from the previous TUN session.
func (m *Manager) TunPrevRoutes() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]string, len(m.tunPrevRoutes))
	copy(cp, m.tunPrevRoutes)
	return cp
}

// PrevState returns state saved for a verified credential identity.
func (m *Manager) PrevState(identity string) *PrevSessionState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if identity == "" {
		return nil
	}
	return m.prevStates[identity]
}

// ClearPrevState removes saved session state after successful restore.
func (m *Manager) ClearPrevState(identity string) {
	if identity == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.prevStates, identity)
}

// FindByIdentity returns the active session for a verified credential identity.
func (m *Manager) FindByIdentity(identity string) (string, bool) {
	if identity == "" {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, ac := range m.sessions {
		if ac.Info.Identity() == identity {
			return id, true
		}
	}
	return "", false
}

// Count returns the number of active sessions.
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

// getConn returns the AgentConn for a session, or nil if not found.
func (m *Manager) getConn(id string) *AgentConn {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[id]
}

// writeCtrlMsg writes a protocol message to the control stream with a write
// deadline so that a stalled TCP/mux write can never hold writeMu indefinitely.
// MUST be called with ac.writeMu held.
const ctrlWriteTimeout = 15 * time.Second

func (ac *AgentConn) writeCtrlMsg(msg *protocol.Message) error {
	if err := ac.Ctrl.SetWriteDeadline(time.Now().Add(ctrlWriteTimeout)); err != nil {
		// Non-fatal — proceed without deadline if the stream doesn't support it.
		_ = err
	}
	err := protocol.WriteMessage(ac.Ctrl, msg)
	// Always clear the deadline so subsequent reads aren't affected.
	_ = ac.Ctrl.SetWriteDeadline(time.Time{})
	return err
}

// WriteCtrl writes a protocol message to the control stream of the given session.
// It serializes access to the control stream to prevent interleaved writes.
func (m *Manager) WriteCtrl(sessionID string, msg *protocol.Message) error {
	ac := m.getConn(sessionID)
	if ac == nil || ac.Ctrl == nil {
		return fmt.Errorf("session %s not connected", sessionID)
	}
	ac.writeMu.Lock()
	defer ac.writeMu.Unlock()
	return ac.writeCtrlMsg(msg)
}

// UpdateTunnelStatus updates a tunnel's status after receiving an ack from the agent.
func (m *Manager) UpdateTunnelStatus(sessionID, tunnelID, boundAddr, errStr string) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.Lock()
	t, ok := ac.tunnels[tunnelID]
	if !ok {
		ac.mu.Unlock()
		return
	}
	t.Pending = false
	if errStr != "" {
		t.Active = false
		t.Error = errStr
		ac.mu.Unlock()
		m.publishEvent(web.EventTunnelError, map[string]string{
			"session_id": sessionID,
			"tunnel_id":  tunnelID,
			"error":      errStr,
		})
	} else {
		t.Active = true
		t.Error = ""
		if boundAddr != "" {
			t.ListenAddr = boundAddr
		}
		ac.mu.Unlock()
		m.publishEvent(web.EventTunnelStart, map[string]string{
			"session_id": sessionID,
			"tunnel_id":  tunnelID,
			"bound_addr": boundAddr,
		})
	}
}

// ListSessions implements web.SessionProvider.
func (m *Manager) ListSessions() []web.SessionInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]web.SessionInfo, 0, len(m.sessions))
	for _, ac := range m.sessions {
		result = append(result, m.buildSessionInfo(ac))
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].CreatedAt != result[j].CreatedAt {
			return result[i].CreatedAt < result[j].CreatedAt
		}
		return result[i].ID < result[j].ID
	})
	return result
}

// GetSession implements web.SessionProvider.
func (m *Manager) GetSession(id string) (web.SessionInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ac, ok := m.sessions[id]
	if !ok {
		return web.SessionInfo{}, false
	}
	return m.buildSessionInfo(ac), true
}

// buildSessionInfo creates a SessionInfo from an AgentConn. Caller must hold m.mu.RLock.
func (m *Manager) buildSessionInfo(ac *AgentConn) web.SessionInfo {
	s := ac.Info
	socksAddr := ""
	var socksActive, socksBytesIn, socksBytesOut int64
	ac.mu.RLock()
	srv := ac.socksServer
	rsocksAddr := ac.rsocksAddr
	tunnelCount := len(ac.tunnels)
	routeCount := len(ac.routes)
	ac.mu.RUnlock()
	if srv != nil {
		socksAddr = srv.Addr()
		socksActive, _, socksBytesIn, socksBytesOut = srv.Stats()
	}
	tunActive := m.tunSession == s.ID && m.tunIface != nil
	tunIface := ""
	if tunActive {
		tunIface = m.tunIface.Name
	}
	return web.SessionInfo{
		ID:              s.ID,
		Hostname:        s.Hostname,
		OS:              s.OS,
		IPs:             s.IPs,
		Active:          s.Active,
		CreatedAt:       s.CreatedAt.Format(time.RFC3339),
		TunActive:       tunActive,
		TunIface:        tunIface,
		TapActive:       m.tapSession == s.ID && m.tapIface != nil,
		BytesIn:         ac.bytesIn.Load(),
		BytesOut:        ac.bytesOut.Load(),
		SocksAddr:       socksAddr,
		RsocksAddr:      rsocksAddr,
		Label:           m.labels[s.ID],
		Transport:       s.Transport,
		AgentVersion:    s.Version,
		PID:             s.PID,
		Tunnels:         tunnelCount,
		Routes:          routeCount,
		SocksActive:     socksActive,
		SocksBytesIn:    socksBytesIn,
		SocksBytesOut:   socksBytesOut,
		RTTMicros:       ac.rtt.Load(),
		ParentSessionID: s.ParentSessionID,
	}
}

// MarkPingSent records the time a ping was sent to the agent.
// Also records activity to prevent session timeout.
func (m *Manager) MarkPingSent(sessionID string) {
	ac := m.getConn(sessionID)
	if ac != nil {
		ac.lastPingSent.Store(time.Now())
	}
	m.RecordActivity(sessionID)
}

// AddBytesIn adds to the session's inbound byte counter.
func (m *Manager) AddBytesIn(sessionID string, n int64) {
	if ac := m.getConn(sessionID); ac != nil {
		ac.bytesIn.Add(n)
	}
}

// AddBytesOut adds to the session's outbound byte counter.
func (m *Manager) AddBytesOut(sessionID string, n int64) {
	if ac := m.getConn(sessionID); ac != nil {
		ac.bytesOut.Add(n)
	}
}

// AddTunnelBytesIn increments the per-tunnel inbound byte counter.
// Also increments the session-level counter for aggregate metrics.
func (m *Manager) AddTunnelBytesIn(sessionID, tunnelID string, n int64) {
	if ac := m.getConn(sessionID); ac != nil {
		ac.bytesIn.Add(n)
		ac.mu.RLock()
		ctr := ac.tunnelBytesIn[tunnelID]
		ac.mu.RUnlock()
		if ctr != nil {
			ctr.Add(n)
		}
	}
}

// AddTunnelBytesOut increments the per-tunnel outbound byte counter.
// Also increments the session-level counter for aggregate metrics.
func (m *Manager) AddTunnelBytesOut(sessionID, tunnelID string, n int64) {
	if ac := m.getConn(sessionID); ac != nil {
		ac.bytesOut.Add(n)
		ac.mu.RLock()
		ctr := ac.tunnelBytesOut[tunnelID]
		ac.mu.RUnlock()
		if ctr != nil {
			ctr.Add(n)
		}
	}
}

// FindTunnelByRemoteAddr returns the tunnel ID whose RemoteAddr matches the
// given address, or empty string if none found. Used by the remote tunnel
// relay to attribute bytes to the correct per-tunnel counter.
func (m *Manager) FindTunnelByRemoteAddr(sessionID, remoteAddr string) string {
	ac := m.getConn(sessionID)
	if ac == nil {
		return ""
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	for id, t := range ac.tunnels {
		if t.RemoteAddr == remoteAddr && t.Direction == "remote" {
			return id
		}
	}
	return ""
}

// TunnelMatchExists returns true if the session already has an active tunnel
// with the same direction, listen address, remote address, and protocol.
func (m *Manager) TunnelMatchExists(sessionID, direction, listen, remote, proto string) bool {
	ac := m.getConn(sessionID)
	if ac == nil {
		return false
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	for _, t := range ac.tunnels {
		if t.Direction == direction && t.ListenAddr == listen && t.RemoteAddr == remote && t.Protocol == proto {
			return true
		}
	}
	return false
}

// RouteMatchExists returns true if the session already has a route for the given CIDR.
func (m *Manager) RouteMatchExists(sessionID, cidr string) bool {
	ac := m.getConn(sessionID)
	if ac == nil {
		return false
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	_, exists := ac.routes[cidr]
	return exists
}

// MarkPongReceived records a pong response and computes RTT.
// Also records activity to prevent session timeout.
func (m *Manager) MarkPongReceived(sessionID string) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	if sent, ok := ac.lastPingSent.Load().(time.Time); ok && !sent.IsZero() {
		ac.rtt.Store(time.Since(sent).Microseconds())
	}
	m.RecordActivity(sessionID)
}

// SetLabel sets a user-defined label for a session.
func (m *Manager) SetLabel(sessionID, label string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if label == "" {
		delete(m.labels, sessionID)
	} else {
		m.labels[sessionID] = label
	}
}

// GetLabel returns the user-defined label for a session.
func (m *Manager) GetLabel(sessionID string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.labels[sessionID]
}

// KillAgent sends MsgDie to the agent so it exits permanently (no reconnect),
// then tears down all server-side infrastructure (same as KillSession).
func (m *Manager) KillAgent(sessionID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	// Send MsgDie to agent — it will exit without reconnecting.
	msg, _ := protocol.EncodeDie()
	if ac.Ctrl != nil {
		ac.writeMu.Lock()
		_ = ac.writeCtrlMsg(msg)
		ac.writeMu.Unlock()
	}
	// Tear down server-side infrastructure.
	m.auditLog(sessionID, "agent_killed", "session="+sessionID, true)
	return m.KillSession(sessionID)
}

// KillSession tears down all tunnels, routes, SOCKS5, and TUN on a session.
func (m *Manager) KillSession(sessionID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	// Stop TUN if this session owns it.
	m.mu.RLock()
	ownsTun := m.tunSession == sessionID && m.tunIface != nil
	ownsTap := m.tapSession == sessionID && m.tapIface != nil
	m.mu.RUnlock()
	if ownsTun {
		_ = m.StopTun(sessionID)
	}
	// Stop TAP if this session owns it.
	if ownsTap {
		_ = m.StopTap(sessionID)
	}
	// Stop SOCKS5 if active.
	if m.IsSOCKS5Active(sessionID) {
		_ = m.StopSOCKS5(sessionID)
	}
	// Remove all tunnels.
	ac.mu.RLock()
	tunnelIDs := make([]string, 0, len(ac.tunnels))
	for tid := range ac.tunnels {
		tunnelIDs = append(tunnelIDs, tid)
	}
	ac.mu.RUnlock()
	for _, tid := range tunnelIDs {
		_ = m.RemoveTunnel(sessionID, tid)
	}
	// Remove all routes.
	ac.mu.RLock()
	routeCIDRs := make([]string, 0, len(ac.routes))
	for cidr := range ac.routes {
		routeCIDRs = append(routeCIDRs, cidr)
	}
	ac.mu.RUnlock()
	for _, cidr := range routeCIDRs {
		_ = m.RemoveRoute(sessionID, cidr)
	}
	// Clear tunWasActive so explicitly killed sessions do not auto-restore TUN.
	ac.mu.Lock()
	ac.tunWasActive = false
	ac.mu.Unlock()
	// Close the mux session to disconnect the agent.
	if ac.Mux != nil {
		ac.Mux.Close()
	}
	m.auditLog(sessionID, "session_killed", "session="+sessionID, true)
	return nil
}

// GetTunnels implements web.SessionProvider.
func (m *Manager) GetTunnels(sessionID string) []web.TunnelInfo {
	ac := m.getConn(sessionID)
	if ac == nil {
		return nil
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if len(ac.tunnels) == 0 {
		return nil
	}
	result := make([]web.TunnelInfo, 0, len(ac.tunnels))
	for _, t := range ac.tunnels {
		copy := *t
		// Merge live per-tunnel byte counters into the returned DTO.
		if ctr, ok := ac.tunnelBytesIn[t.ID]; ok {
			copy.BytesIn = ctr.Load()
		}
		if ctr, ok := ac.tunnelBytesOut[t.ID]; ok {
			copy.BytesOut = ctr.Load()
		}
		result = append(result, copy)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})
	return result
}

// GetRoutes implements web.SessionProvider.
func (m *Manager) GetRoutes(sessionID string) []web.RouteInfo {
	ac := m.getConn(sessionID)
	if ac == nil {
		return nil
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if len(ac.routes) == 0 {
		return nil
	}
	result := make([]web.RouteInfo, 0, len(ac.routes))
	for _, r := range ac.routes {
		result = append(result, *r)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CIDR < result[j].CIDR
	})
	return result
}

// AddTunnel implements web.SessionProvider.
// Sends a TunnelRequest to the agent and stores the tunnel optimistically.
func (m *Manager) AddTunnel(sessionID, direction, listen, remote, proto string) (web.TunnelInfo, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return web.TunnelInfo{}, fmt.Errorf("session %s not found", sessionID)
	}

	if _, _, err := net.SplitHostPort(listen); err != nil {
		return web.TunnelInfo{}, fmt.Errorf("invalid listen address %q: %w", listen, err)
	}
	if direction == "relay" {
		if remote == "" {
			remote = "server"
		}
	} else if _, _, err := net.SplitHostPort(remote); err != nil {
		return web.TunnelInfo{}, fmt.Errorf("invalid remote address %q: %w", remote, err)
	}

	tunnelID := genID()

	info := &web.TunnelInfo{
		ID:         tunnelID,
		SessionID:  sessionID,
		Direction:  direction,
		ListenAddr: listen,
		RemoteAddr: remote,
		Protocol:   proto,
		Pending:    true, // wait for agent ack before marking active
	}
	// Record pending tunnel BEFORE sending request so an immediate inbound
	// remote-tunnel stream is recognized as authorized.
	ac.mu.Lock()
	ac.tunnels[tunnelID] = info
	if _, ok := ac.tunnelBytesIn[tunnelID]; !ok {
		ac.tunnelBytesIn[tunnelID] = &atomic.Int64{}
	}
	if _, ok := ac.tunnelBytesOut[tunnelID]; !ok {
		ac.tunnelBytesOut[tunnelID] = &atomic.Int64{}
	}
	ac.mu.Unlock()

	// Send tunnel request to agent.
	if ac.Ctrl != nil {
		req := &protocol.TunnelRequestPayload{
			ID:         tunnelID,
			Direction:  direction,
			ListenAddr: listen,
			RemoteAddr: remote,
			Protocol:   proto,
		}
		msg, err := protocol.EncodeTunnelRequest(req)
		if err != nil {
			ac.mu.Lock()
			delete(ac.tunnels, tunnelID)
			ac.mu.Unlock()
			return web.TunnelInfo{}, fmt.Errorf("encode tunnel request: %w", err)
		}
		ac.writeMu.Lock()
		err = ac.writeCtrlMsg(msg)
		ac.writeMu.Unlock()
		if err != nil {
			ac.mu.Lock()
			delete(ac.tunnels, tunnelID)
			ac.mu.Unlock()
			return web.TunnelInfo{}, fmt.Errorf("send tunnel request: %w", err)
		}
	}

	m.auditLog(sessionID, "tunnel_add", fmt.Sprintf("direction=%s, listen=%s, remote=%s", direction, listen, remote), true)
	ac.mu.RLock()
	snapshot := *info
	ac.mu.RUnlock()
	return snapshot, nil
}

// AddReverseTunnel is a convenience wrapper around AddTunnel for the common
// "remote" direction case. It creates a tunnel where the agent listens on
// `remote` and forwards to the server's `listen` address.
//
// Example: AddReverseTunnel(sessID, "0.0.0.0:4444", "10.0.0.5:80", "tcp")
// → agent listens on 10.0.0.5:80, forwards to server's 0.0.0.0:4444
func (m *Manager) AddReverseTunnel(sessionID, listen, remote, proto string) (web.TunnelInfo, error) {
	return m.AddTunnel(sessionID, "remote", listen, remote, proto)
}

// RemoveTunnel implements web.SessionProvider.
// Sends a TunnelClose to the agent and removes the tunnel from tracking.
func (m *Manager) RemoveTunnel(sessionID, tunnelID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}

	if ac.Ctrl != nil {
		msg := protocol.EncodeTunnelClose(tunnelID)
		ac.writeMu.Lock()
		err := ac.writeCtrlMsg(msg)
		ac.writeMu.Unlock()
		if err != nil {
			fmt.Fprintf(m.errLog, "[!] RemoveTunnel: send close to agent %s: %v\n", sessionID, err)
		}
	}

	ac.mu.Lock()
	delete(ac.tunnels, tunnelID)
	ac.mu.Unlock()

	m.publishEvent(web.EventTunnelStop, map[string]string{"id": sessionID, "tunnel_id": tunnelID})

	m.auditLog(sessionID, "tunnel_remove", "tunnel_id="+tunnelID, true)

	return nil
}

// StopTunnel sends a TunnelClose to the agent and marks the tunnel inactive,
// but keeps the tunnel definition so it can be restarted later.
func (m *Manager) StopTunnel(sessionID, tunnelID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}

	// Check and update state atomically under a single Lock to prevent TOCTOU
	// between the guard check and the state write.
	ac.mu.Lock()
	t, ok := ac.tunnels[tunnelID]
	if !ok {
		ac.mu.Unlock()
		return fmt.Errorf("tunnel %s not found", tunnelID)
	}
	if !t.Active && !t.Pending {
		ac.mu.Unlock()
		return fmt.Errorf("tunnel %s already stopped", tunnelID)
	}
	t.Active = false
	t.Pending = false
	ac.mu.Unlock()

	// Send TunnelClose to agent outside the tunnel lock.
	if ac.Ctrl != nil {
		msg := protocol.EncodeTunnelClose(tunnelID)
		ac.writeMu.Lock()
		err := ac.writeCtrlMsg(msg)
		ac.writeMu.Unlock()
		if err != nil {
			fmt.Fprintf(m.errLog, "[!] StopTunnel: send close to agent %s: %v\n", sessionID, err)
		}
	}

	m.publishEvent(web.EventTunnelStop, map[string]string{"id": sessionID, "tunnel_id": tunnelID})

	m.auditLog(sessionID, "tunnel_stop", "tunnel_id="+tunnelID, true)

	return nil
}

// StartTunnel re-sends a TunnelRequest to the agent for an existing inactive tunnel.
func (m *Manager) StartTunnel(sessionID, tunnelID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}

	if ac.Ctrl == nil {
		return fmt.Errorf("session %s has no control stream", sessionID)
	}

	// Check and mark pending atomically under a single Lock to prevent TOCTOU
	// between the active guard and the state update.
	ac.mu.Lock()
	t, ok := ac.tunnels[tunnelID]
	if !ok {
		ac.mu.Unlock()
		return fmt.Errorf("tunnel %s not found", tunnelID)
	}
	if t.Active {
		ac.mu.Unlock()
		return fmt.Errorf("tunnel %s already active", tunnelID)
	}
	t.Pending = true
	t.Error = ""
	// Capture fields needed for the request while lock is still held.
	req := &protocol.TunnelRequestPayload{
		ID:         tunnelID,
		Direction:  t.Direction,
		ListenAddr: t.ListenAddr,
		RemoteAddr: t.RemoteAddr,
		Protocol:   t.Protocol,
	}
	ac.mu.Unlock()

	// Re-send TunnelRequest to agent outside the tunnel lock.
	msg, err := protocol.EncodeTunnelRequest(req)
	if err != nil {
		return fmt.Errorf("encode tunnel request: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("send tunnel request: %w", err)
	}

	m.auditLog(sessionID, "tunnel_start", "tunnel_id="+tunnelID, true)
	return nil
}

// findCurrentRoute returns the kernel route arguments (e.g. ["via", "10.150.40.1", "dev", "capstone"])
// for the current best route to ip. Used to install a /32 exclusion host route via the real gateway
// before a broader TUN route is added, preserving existing management connections.
func findCurrentRoute(ip string) ([]string, error) {
	out, err := exec.Command("ip", "route", "get", ip).Output()
	if err != nil {
		return nil, fmt.Errorf("ip route get %s: %w", ip, err)
	}
	fields := strings.Fields(string(out))
	var via, dev string
	for i, f := range fields {
		switch f {
		case "via":
			if i+1 < len(fields) {
				via = fields[i+1]
			}
		case "dev":
			if i+1 < len(fields) {
				dev = fields[i+1]
			}
		}
	}
	if dev == "" {
		return nil, fmt.Errorf("no interface in route output for %s", ip)
	}
	if via != "" {
		return []string{"via", via, "dev", dev}, nil
	}
	return []string{"dev", dev}, nil
}

// AddRoute implements web.SessionProvider.
// Sends a RouteAdd to the agent and stores the route.
func (m *Manager) AddRoute(sessionID, cidr string) (web.RouteInfo, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return web.RouteInfo{}, fmt.Errorf("session %s not found", sessionID)
	}

	// Pre-insert under lock: if two goroutines race on reconnect auto-restore,
	// only the first past this lock sends MsgRouteAdd to the agent.
	info := &web.RouteInfo{
		CIDR:      cidr,
		SessionID: sessionID,
		Active:    true,
	}
	ac.mu.Lock()
	if existing, ok := ac.routes[cidr]; ok {
		ac.mu.Unlock()
		return *existing, nil
	}
	ac.routes[cidr] = info
	ac.mu.Unlock()

	m.publishEvent(web.EventRouteAdd, map[string]string{"id": sessionID, "cidr": cidr})

	if ac.Ctrl != nil {
		payload := &protocol.RoutePayload{CIDR: cidr, Gateway: "default"}
		msg, err := protocol.EncodeRouteAdd(payload)
		if err != nil {
			ac.mu.Lock()
			delete(ac.routes, cidr)
			ac.mu.Unlock()
			return web.RouteInfo{}, fmt.Errorf("encode route add: %w", err)
		}
		ac.writeMu.Lock()
		err = ac.writeCtrlMsg(msg)
		ac.writeMu.Unlock()
		if err != nil {
			ac.mu.Lock()
			delete(ac.routes, cidr)
			ac.mu.Unlock()
			return web.RouteInfo{}, fmt.Errorf("send route add: %w", err)
		}
	}

	// If TUN is active for this session, add kernel route via TUN interface.
	// Snapshot tunIface while holding m.mu.RLock, then release before any ac.mu operations
	// to maintain consistent lock ordering (m.mu must never be held while acquiring ac.mu).
	m.mu.RLock()
	var iface *tun.Interface
	if m.tunIface != nil && m.tunSession == sessionID {
		iface = m.tunIface
	}
	m.mu.RUnlock()

	if iface != nil {
		// Auto-protect management connection: if this route covers the agent's remote
		// IP, insert a /32 host route via the current real gateway first so that the
		// existing SSH/management session survives the broader route being installed.
		// This is the automatic equivalent of ligolo-ng's manual /32 exclusion step.
		agentHost, _, _ := net.SplitHostPort(ac.Info.Remote)
		if agentHost != "" {
			if agentIP := net.ParseIP(agentHost); agentIP != nil {
				if _, network, nerr := net.ParseCIDR(cidr); nerr == nil && network.Contains(agentIP) {
					exclCIDR := agentHost + "/32"
					if routeArgs, rerr := findCurrentRoute(agentHost); rerr == nil {
						addArgs := append([]string{"route", "add", exclCIDR}, routeArgs...)
						if out, cmdErr := exec.Command("ip", addArgs...).CombinedOutput(); cmdErr == nil {
							ac.mu.Lock()
							ac.exclusionRoutes[cidr] = exclCIDR
							ac.mu.Unlock()
							fmt.Fprintf(m.log, "[*] /32 exclusion added: %s\n", exclCIDR)
						} else if !strings.Contains(string(out), "File exists") {
							fmt.Fprintf(m.errLog, "[!] /32 exclusion %s failed: %s\n", exclCIDR, strings.TrimSpace(string(out)))
						}
					} else {
						fmt.Fprintf(m.errLog, "[!] Route %s covers agent IP — could not determine real gateway: %v\n", cidr, rerr)
					}
				}
			}
		}
		iface.AddRoute(cidr)
	}

	m.auditLog(sessionID, "route_add", "cidr="+cidr, true)
	return *info, nil
}

// RemoveRoute implements web.SessionProvider.
// Sends a RouteRemove to the agent and removes the route from tracking.
func (m *Manager) RemoveRoute(sessionID, cidr string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}

	if ac.Ctrl != nil {
		payload := &protocol.RoutePayload{CIDR: cidr}
		msg, err := protocol.EncodeRouteRemove(payload)
		if err != nil {
			return fmt.Errorf("encode route remove: %w", err)
		}
		ac.writeMu.Lock()
		err = ac.writeCtrlMsg(msg)
		ac.writeMu.Unlock()
		if err != nil {
			return fmt.Errorf("send route remove: %w", err)
		}
	}

	ac.mu.Lock()
	delete(ac.routes, cidr)
	exclCIDR := ac.exclusionRoutes[cidr]
	if exclCIDR != "" {
		delete(ac.exclusionRoutes, cidr)
	}
	ac.mu.Unlock()

	// If TUN is active for this session, remove kernel route from TUN interface.
	m.mu.RLock()
	if m.tunIface != nil && m.tunSession == sessionID {
		m.tunIface.RemoveRoute(cidr)
		if exclCIDR != "" {
			_ = exec.Command("ip", "route", "del", exclCIDR).Run()
			fmt.Fprintf(m.log, "[*] Removed /32 exclusion %s\n", exclCIDR)
		}
	}
	m.mu.RUnlock()

	m.publishEvent(web.EventRouteRemove, map[string]string{"id": sessionID, "cidr": cidr})

	m.auditLog(sessionID, "route_remove", "cidr="+cidr, true)

	return nil
}

// genID returns a random 8-byte hex identifier.
func genID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Server listens for incoming agent connections and creates mux sessions.
type Server struct {
	// ListenAddr is the TCP address to listen on.
	ListenAddr string
	// TLSConfig is optional; if nil, connections are plain TCP.
	TLSConfig *tls.Config
	// Manager tracks connected sessions.
	Manager *Manager
	// OnConnection is called for each accepted agent connection.
	OnConnection func(conn net.Conn)

	listener net.Listener
	mu       sync.Mutex
	done     chan struct{}
	stopOnce sync.Once
}

// NewServer creates a Server with the given configuration.
func NewServer(listenAddr string, tlsCfg *tls.Config, mgr *Manager) *Server {
	return &Server{
		ListenAddr: listenAddr,
		TLSConfig:  tlsCfg,
		Manager:    mgr,
		done:       make(chan struct{}),
	}
}

// Start begins accepting connections. Blocks until Stop is called or an error occurs.
func (s *Server) Start() error {
	var ln net.Listener
	var err error

	network := transport.NetworkForAddr(s.ListenAddr, "tcp")
	if s.TLSConfig != nil {
		ln, err = tls.Listen(network, s.ListenAddr, s.TLSConfig)
	} else {
		ln, err = net.Listen(network, s.ListenAddr)
	}
	if err != nil {
		return fmt.Errorf("session server listen: %w", err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return nil // clean shutdown
			default:
				return fmt.Errorf("session server accept: %w", err)
			}
		}
		transport.TuneConn(conn)
		if s.OnConnection != nil {
			go s.OnConnection(conn)
		} else {
			// Default handler: close connection when no handler is configured.
			conn.Close()
		}
	}
}

// Addr returns the actual listen address. Useful when binding to port 0.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return ""
}

// Stop gracefully shuts down the server.
func (s *Server) Stop() error {
	s.stopOnce.Do(func() { close(s.done) })
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// --- TUN mode methods ---

// isSessionDead returns true if the session has been removed from the manager
// or its underlying mux connection is closed. Must be called with m.mu held.
func (m *Manager) isSessionDead(id string) bool {
	ac, exists := m.sessions[id]
	if !exists {
		return true // Already removed
	}
	if ac.Mux != nil && ac.Mux.IsClosed() {
		return true // Mux connection dead
	}
	return false
}

// reclaimStaleTun checks whether the current TUN owner is a dead session and
// cleans up if so. Must NOT hold m.mu on entry — it acquires it internally.
// Returns true if a stale lock was reclaimed.
func (m *Manager) reclaimStaleTun() bool {
	m.mu.Lock()
	if m.tunSession == "" {
		m.mu.Unlock()
		return false
	}
	if !m.isSessionDead(m.tunSession) {
		m.mu.Unlock()
		return false
	}
	// Dead session — reclaim TUN lock.
	owner := m.tunSession
	iface := m.tunIface
	cancel := m.tunCancel
	ac := m.sessions[owner] // capture BEFORE unlock to avoid race with Remove(owner)
	m.tunIface = nil
	m.tunSession = ""
	m.tunCancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if iface != nil {
		iface.Close()
	}
	// Clean up any /32 exclusion routes left by the dead session.
	if ac != nil {
		ac.mu.Lock()
		for _, exclCIDR := range ac.exclusionRoutes {
			_ = exec.Command("ip", "route", "del", exclCIDR).Run()
		}
		ac.exclusionRoutes = make(map[string]string)
		ac.mu.Unlock()
	}
	fmt.Fprintf(m.errLog, "[*] Reclaimed stale TUN lock from dead session %s\n", owner)
	return true
}

// StartTun activates the TUN interface for transparent routing on the given session.
// Only one session can own the TUN interface at a time.
func (m *Manager) StartTun(sessionID string) error {
	m.reclaimStaleTun()
	m.mu.Lock()
	if m.tunSession != "" {
		m.mu.Unlock()
		return fmt.Errorf("TUN already active on session %s", m.tunSession)
	}
	m.tunSession = sessionID // Claim immediately to prevent TOCTOU race
	m.mu.Unlock()

	// Release claim on any failure below.
	releaseOnFail := true
	defer func() {
		if releaseOnFail {
			m.mu.Lock()
			if m.tunSession == sessionID {
				m.tunSession = ""
			}
			m.mu.Unlock()
		}
	}()

	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return fmt.Errorf("session %s has no control stream", sessionID)
	}

	// Create and configure TUN interface.
	iface, err := tun.New("")
	if err != nil {
		return fmt.Errorf("create TUN: %w", err)
	}
	ip, mask := tun.DefaultMagicIP()
	if err := iface.Configure(ip, mask); err != nil {
		iface.Close()
		return fmt.Errorf("configure TUN: %w", err)
	}

	// Prepare to receive data stream from agent.
	ac.mu.Lock()
	ac.tunReady = make(chan error, 1)
	ac.mu.Unlock()

	// Send MsgTunStart on control stream.
	msg := protocol.EncodeTunStart()
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		iface.Close()
		return fmt.Errorf("send TUN start: %w", err)
	}

	// Wait for agent to confirm TUN mode (signaled via HandleTunAck).
	tunTimer := time.NewTimer(20 * time.Second)
	defer tunTimer.Stop()
	select {
	case readyErr := <-ac.tunReady:
		if readyErr != nil {
			iface.Close()
			ac.mu.Lock()
			ac.tunReady = nil
			ac.mu.Unlock()
			return fmt.Errorf("agent TUN start: %w", readyErr)
		}
	case <-tunTimer.C:
		iface.Close()
		ac.mu.Lock()
		ac.tunReady = nil
		ac.mu.Unlock()
		if ac.Ctrl != nil {
			stopMsg := protocol.EncodeTunStop()
			ac.writeMu.Lock()
			_ = ac.writeCtrlMsg(stopMsg)
			ac.writeMu.Unlock()
		}
		return fmt.Errorf("TUN start timeout: agent did not respond in 20s")
	}

	ac.mu.Lock()
	ac.tunWasActive = true
	ac.mu.Unlock()

	// Store TUN state and start server-side relay.
	tunCtx, tunCancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.tunIface = iface
	m.tunSession = sessionID
	m.tunCancel = tunCancel
	m.mu.Unlock()
	releaseOnFail = false

	go m.tunServerRelay(tunCtx, iface, ac)

	// Re-apply kernel routes for any routes already tracked on this session.
	// Use remove-before-add to clear any stale entries from a previous TUN interface.
	ac.mu.RLock()
	for cidr := range ac.routes {
		_ = iface.RemoveRoute(cidr) // ignore error if route doesn't exist yet
		if err := iface.AddRoute(cidr); err != nil {
			fmt.Fprintf(m.errLog, "[!] TUN re-add route %s: %v\n", cidr, err)
		}
	}
	ac.mu.RUnlock()

	fmt.Printf("[*] TUN active on session %s — add routes with 'route add <cidr>'\n", sessionID)

	m.publishEvent(web.EventTunStart, map[string]string{"id": sessionID, "iface": iface.Name})
	m.auditLog(sessionID, "tun_start", "session="+sessionID, true)
	return nil
}

// StopTun deactivates the TUN interface for the given session.
func (m *Manager) StopTun(sessionID string) error {
	m.mu.Lock()
	if m.tunSession == "" {
		m.mu.Unlock()
		return nil // Already stopped — idempotent
	}
	if m.tunSession != sessionID {
		m.mu.Unlock()
		return fmt.Errorf("TUN not active on session %s", sessionID)
	}
	iface := m.tunIface
	tunCancel := m.tunCancel
	m.tunIface = nil
	m.tunSession = ""
	m.tunCancel = nil
	m.mu.Unlock()

	// Cancel relay goroutines.
	if tunCancel != nil {
		tunCancel()
	}

	// Close TUN interface.
	if iface != nil {
		iface.Close()
	}

	ac := m.getConn(sessionID)
	if ac != nil {
		ac.mu.Lock()
		ac.tunReady = nil
		// Remove any /32 exclusion routes that were auto-added to protect management access.
		for _, exclCIDR := range ac.exclusionRoutes {
			_ = exec.Command("ip", "route", "del", exclCIDR).Run()
		}
		ac.exclusionRoutes = make(map[string]string)
		ac.mu.Unlock()

		// Send MsgTunStop to agent.
		if ac.Ctrl != nil {
			stopMsg := protocol.EncodeTunStop()
			ac.writeMu.Lock()
			err := ac.writeCtrlMsg(stopMsg)
			ac.writeMu.Unlock()
			if err != nil {
				return fmt.Errorf("send TUN stop to agent: %w", err)
			}
		}
	}

	m.publishEvent(web.EventTunStop, map[string]string{"id": sessionID})
	m.auditLog(sessionID, "tun_stop", "session="+sessionID, true)
	return nil
}

// HandleTunAck processes a TUN start acknowledgment from the agent.
// Signals ac.tunReady with nil on success or an error on failure.
func (m *Manager) HandleTunAck(sessionID, errStr string) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.RLock()
	ch := ac.tunReady
	ac.mu.RUnlock()
	if ch == nil {
		return
	}
	var sendErr error
	if errStr != "" {
		sendErr = fmt.Errorf("%s", errStr)
	}
	select {
	case ch <- sendErr:
	default:
	}
}

// IsTunActive returns whether TUN mode is active for the given session.
func (m *Manager) IsTunActive(sessionID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tunSession == sessionID && m.tunIface != nil
}

// GetTunInfo returns the actual TUN interface name and magic IP for the given session.
// Returns empty strings if TUN is not active for that session.
func (m *Manager) GetTunInfo(sessionID string) (ifaceName, magicIP string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.tunIface == nil || m.tunSession != sessionID {
		return "", ""
	}
	ip, _ := tun.DefaultMagicIP()
	return m.tunIface.Name, ip.String()
}

// --- TAP (Layer 2) methods ---

// StartTap activates TAP mode on the given session, creating a TAP interface
// on the operator side and telling the agent to open an AF_PACKET raw socket
// on the specified interface (or auto-detect if empty).
// reclaimStaleTap checks whether the current TAP owner is a dead session and
// cleans up if so. Same logic as reclaimStaleTun.
func (m *Manager) reclaimStaleTap() bool {
	m.mu.Lock()
	if m.tapSession == "" {
		m.mu.Unlock()
		return false
	}
	if !m.isSessionDead(m.tapSession) {
		m.mu.Unlock()
		return false
	}
	owner := m.tapSession
	tapIface := m.tapIface
	cancel := m.tapCancel
	m.tapIface = nil
	m.tapSession = ""
	m.tapCancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if tapIface != nil {
		tapIface.Close()
	}
	fmt.Fprintf(m.errLog, "[*] Reclaimed stale TAP lock from dead session %s\n", owner)
	return true
}

// StartTap activates TAP (Layer 2) mode on the given session.
// tapCIDR configures the IP on the operator-side TAP interface (e.g. "10.10.10.200/24");
// agentIface names the network interface the agent should capture on (e.g. "eth0");
// empty agentIface means the agent auto-detects via DefaultInterface().
// relayPorts optionally instructs the agent to relay specific TCP ports inbound
// to the operator; nil or empty means raw L2 only.
func (m *Manager) StartTap(sessionID, tapCIDR, agentIface string, relayPorts []protocol.RelayPortMapping) error {
	m.reclaimStaleTap()
	m.mu.Lock()
	if m.tapSession != "" {
		m.mu.Unlock()
		return fmt.Errorf("TAP already active on session %s", m.tapSession)
	}
	m.tapSession = sessionID
	m.mu.Unlock()

	releaseOnFail := true
	defer func() {
		if releaseOnFail {
			m.mu.Lock()
			if m.tapSession == sessionID {
				m.tapSession = ""
			}
			m.mu.Unlock()
		}
	}()

	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return fmt.Errorf("session %s has no control stream", sessionID)
	}

	// Parse operator-side CIDR for the local TAP interface IP.
	var tapIP net.IP
	var tapMask net.IPMask
	if tapCIDR != "" {
		var parseErr error
		tapIP, tapMask, parseErr = parseTAPAddr(tapCIDR)
		if parseErr != nil {
			return parseErr
		}
	}

	// Check for route conflicts with existing TUN before proceeding.
	if tapIP != nil && tapMask != nil {
		if conflict := m.checkTapRouteConflict(tapIP, tapMask); conflict != "" {
			return fmt.Errorf("TAP CIDR %s conflicts with existing TUN route (%s)", tapCIDR, conflict)
		}
	}

	// Prepare to receive data stream from agent.
	// NOTE: We do NOT create the TAP interface yet — that installs routes that can
	// steal traffic from existing TUN interfaces. We wait for the agent to confirm
	// it can handle TAP mode BEFORE touching the operator-side network stack.
	ac.mu.Lock()
	ac.tapReady = make(chan error, 1)
	ac.mu.Unlock()

	// Send MsgTapStart — agentIface is the agent-side capture interface name,
	// never the operator-side CIDR. RelayPorts forwarded verbatim to agent.
	payload := &protocol.TapStartPayload{Interface: agentIface, RelayPorts: relayPorts}
	msg, err := protocol.EncodeTapStart(payload)
	if err != nil {
		return fmt.Errorf("encode TAP start: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("send TAP start: %w", err)
	}

	// Wait for the agent to confirm and open the data stream.
	// Only AFTER the agent succeeds do we create the TAP interface.
	tapTimer := time.NewTimer(20 * time.Second)
	defer tapTimer.Stop()
	var readyErr error
	select {
	case readyErr = <-ac.tapReady:
	case <-tapTimer.C:
		return fmt.Errorf("TAP start timeout: agent did not respond in 20s")
	}

	// Agent confirmed (or reported error). Now create the TAP interface.
	if readyErr != nil {
		return fmt.Errorf("agent TAP start: %w", readyErr)
	}

	// Create TAP interface on operator side — NOW, after agent confirmation.
	tapIface, err := tun.NewTAP("")
	if err != nil {
		// Notify agent we failed after its ack
		go m.StopTap(sessionID)
		return fmt.Errorf("create TAP: %w", err)
	}
	if err := tapIface.Configure(tapIP, tapMask); err != nil {
		tapIface.Close()
		go m.StopTap(sessionID)
		return fmt.Errorf("configure TAP: %w", err)
	}

	// Store TAP state and start relay goroutines.
	tapCtx, tapCancel := context.WithCancel(context.Background())
	tapAddrStr := ""
	if tapIP != nil {
		prefix, _ := tapMask.Size()
		tapAddrStr = fmt.Sprintf("%s/%d", tapIP, prefix)
	}
	m.mu.Lock()
	m.tapIface = tapIface
	m.tapSession = sessionID
	m.tapCancel = tapCancel
	m.tapAddr = tapAddrStr
	m.mu.Unlock()
	releaseOnFail = false

	go m.tapRelayToStream(tapCtx, tapIface, ac)
	go m.tapRelayFromStream(tapCtx, tapIface, ac)

	if tapIP != nil {
		prefix, _ := tapMask.Size()
		fmt.Printf("[*] TAP active on session %s — %s assigned %s/%d\n", sessionID, tapIface.Name, tapIP, prefix)
	} else {
		fmt.Printf("[*] TAP active on session %s — %s is up (no IP assigned, use 'ip addr add' manually)\n", sessionID, tapIface.Name)
	}
	m.publishEvent(web.EventTapStart, map[string]string{"id": sessionID, "iface": tapIface.Name, "addr": tapAddrStr})
	m.auditLog(sessionID, "tap_start", fmt.Sprintf("session=%s, cidr=%s", sessionID, tapCIDR), true)
	return nil
}

// parseTAPAddr parses a user-supplied CIDR (e.g. "10.10.10.200/24") into IP and mask.
func parseTAPAddr(cidr string) (net.IP, net.IPMask, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, nil, fmt.Errorf("IPv6 not supported for TAP: %s", cidr)
	}
	return ip4, ipnet.Mask, nil
}

// checkTapRouteConflict checks if the proposed TAP CIDR overlaps with any route
// currently active on the operator's TUN interface. Returns a non-empty string
// describing the conflict, or "" if no conflict exists.
//
// NOTE: Must NOT be called while holding m.mu — the codebase enforces a strict
// lock ordering where m.mu must never be held while acquiring ac.mu.
func (m *Manager) checkTapRouteConflict(tapIP net.IP, tapMask net.IPMask) string {
	m.mu.RLock()
	if m.tunIface == nil {
		m.mu.RUnlock()
		return ""
	}
	// Snapshot the session IDs we need to check, then release m.mu
	// before acquiring any ac.mu (lock ordering: never hold m.mu while acquiring ac.mu).
	sessionIDs := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		sessionIDs = append(sessionIDs, id)
	}
	m.mu.RUnlock()

	// Now check each session's routes without holding m.mu.
	for _, id := range sessionIDs {
		ac := m.getConn(id)
		if ac == nil {
			continue
		}
		ac.mu.RLock()
		for cidr := range ac.routes {
			if networksOverlap(tapIP, tapMask, cidr) {
				ac.mu.RUnlock()
				return cidr
			}
		}
		ac.mu.RUnlock()
	}
	return ""
}

// networksOverlap checks if two IPv4 networks overlap.
func networksOverlap(ip1 net.IP, mask1 net.IPMask, cidr2 string) bool {
	_, net2, err := net.ParseCIDR(cidr2)
	if err != nil {
		return false
	}
	ip2 := net2.IP.To4()
	if ip2 == nil {
		return false
	}
	mask2 := net2.Mask
	// Two networks overlap if they share any addresses.
	// This is true when: net1 contains net2's base, OR net2 contains net1's base.
	subnet1 := ip1.Mask(mask1)
	subnet2 := ip2.Mask(mask2)
	return subnet1.Mask(mask2).Equal(subnet2) || subnet2.Mask(mask1).Equal(subnet1)
}

// StopTap deactivates TAP mode.
func (m *Manager) StopTap(sessionID string) error {
	m.mu.Lock()
	if m.tapSession == "" {
		m.mu.Unlock()
		return nil
	}
	if m.tapSession != sessionID {
		m.mu.Unlock()
		return fmt.Errorf("TAP not active on session %s", sessionID)
	}
	iface := m.tapIface
	tapCancel := m.tapCancel
	m.tapIface = nil
	m.tapSession = ""
	m.tapCancel = nil
	m.mu.Unlock()

	ac := m.getConn(sessionID)
	if ac != nil {
		// 1. Signal the agent first so it can close cleanly before the stream drops.
		if ac.Ctrl != nil {
			stopMsg := protocol.EncodeTapStop()
			ac.writeMu.Lock()
			_ = ac.writeCtrlMsg(stopMsg)
			ac.writeMu.Unlock()
		}

		// 2. Close the data stream after the agent has been notified.
		ac.mu.Lock()
		if ac.tapStream != nil {
			ac.tapStream.Close()
			ac.tapStream = nil
		}
		ac.tapActive = false
		ac.tapReady = nil
		ac.mu.Unlock()
	}

	// 3. Cancel relay goroutines and close the TAP fd last.
	if tapCancel != nil {
		tapCancel()
	}
	if iface != nil {
		iface.Close()
	}
	m.publishEvent(web.EventTapStop, map[string]string{"id": sessionID})
	m.auditLog(sessionID, "tap_stop", "session="+sessionID, true)
	return nil
}

// IsTapActive returns whether TAP mode is active for the given session.
func (m *Manager) IsTapActive(sessionID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tapSession == sessionID && m.tapIface != nil
}

// TapAddr returns the assigned TAP IP address (e.g. "10.10.10.200/24").
func (m *Manager) TapAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tapAddr
}

// HandleTapAck processes a TapStartAck from the agent.
func (m *Manager) HandleTapAck(sessionID, errStr string) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.RLock()
	ch := ac.tapReady
	ac.mu.RUnlock()
	if ch == nil {
		return
	}
	if errStr != "" {
		select {
		case ch <- fmt.Errorf("%s", errStr):
		default:
		}
	} else {
		select {
		case ch <- nil:
		default:
		}
	}
}

// HandleTapDataStream stores the agent's TAP data stream and signals readiness.
func (m *Manager) HandleTapDataStream(sessionID string, stream net.Conn) {
	ac := m.getConn(sessionID)
	if ac == nil {
		stream.Close()
		return
	}
	ac.mu.Lock()
	if ac.tapStream != nil {
		ac.tapStream.Close()
	}
	ac.tapStream = stream
	ac.tapActive = true
	ch := ac.tapReady
	ac.mu.Unlock()
	if ch != nil {
		select {
		case ch <- nil:
		default:
		}
	}
}

// tapRelayToStream reads Ethernet frames from the TAP interface and sends
// them through the yamux stream to the agent.
// A per-frame write deadline is applied so a stalled yamux stream cannot
// block this goroutine indefinitely after agent disconnect.
const relayWriteTimeout = 30 * time.Second

func (m *Manager) tapRelayToStream(ctx context.Context, iface *tun.TAPInterface, ac *AgentConn) {
	buf := make([]byte, tun.MaxFrameSize+64)
	ac.mu.RLock()
	stream := ac.tapStream
	ac.mu.RUnlock()
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := iface.Read(buf[4:])
		if err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(m.errLog, "[!] TAP read error: %v\n", err)
			}
			return
		}
		if stream == nil {
			ac.mu.RLock()
			stream = ac.tapStream
			ac.mu.RUnlock()
			if stream == nil {
				select {
				case <-time.After(50 * time.Millisecond):
				case <-ctx.Done():
					return
				}
				continue
			}
		}
		binary.BigEndian.PutUint32(buf[:4], uint32(n))
		_ = stream.SetWriteDeadline(time.Now().Add(relayWriteTimeout))
		_, writeErr := stream.Write(buf[:4+n])
		_ = stream.SetWriteDeadline(time.Time{})
		if writeErr != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(m.errLog, "[!] TAP write-to-stream error: %v\n", writeErr)
				go m.StopTap(ac.Info.ID)
			}
			return
		}
		ac.bytesOut.Add(int64(n))
	}
}

// tapRelayFromStream reads Ethernet frames from the yamux stream and writes
// them to the TAP interface using a non-blocking write queue.
//
// Congestion model: a 512-frame buffered channel decouples the yamux read path
// from the OS interface write path. If the queue is full (L2 congestion), the
// incoming frame is dropped — mimicking an overwhelmed Ethernet switch port.
// This is intentional: TAP operates at Layer 2 where dropping > backpressure is
// the correct response. Backpressure would propagate through yamux and stall the
// entire multiplexer, manifesting as the "172s timeout" saturation bug seen with
// the old single-stream TUN design.
func (m *Manager) tapRelayFromStream(ctx context.Context, iface *tun.TAPInterface, ac *AgentConn) {
	var stream net.Conn
	for stream == nil {
		if ctx.Err() != nil {
			return
		}
		ac.mu.RLock()
		stream = ac.tapStream
		ac.mu.RUnlock()
		if stream == nil {
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				return
			}
		}
	}

	// Buffered write queue: 512 frames gives ~8MB headroom at 16KB MTU.
	// The consumer goroutine is the only one that touches iface.Write, so
	// no locking on the write path is needed.
	const tapWriteQueueDepth = 512
	writeQueue := make(chan []byte, tapWriteQueueDepth)

	// Consumer: drains the queue into the TAP interface.
	go func() {
		for frame := range writeQueue {
			_, writeErr := iface.Write(frame)
			protocol.PutPacketBuf(frame)
			if writeErr != nil {
				if ctx.Err() == nil {
					fmt.Fprintf(m.errLog, "[!] TAP write-to-iface error: %v\n", writeErr)
					go m.StopTap(ac.Info.ID)
				}
				return
			}
		}
	}()

	// Producer: reads frames from the yamux stream and enqueues them.
	for {
		if ctx.Err() != nil {
			close(writeQueue)
			return
		}
		frame, err := protocol.ReadRawPacket(stream)
		if err != nil {
			close(writeQueue)
			if ctx.Err() == nil {
				fmt.Fprintf(m.errLog, "[!] TAP read-from-stream error: %v\n", err)
				go m.StopTap(ac.Info.ID)
			}
			return
		}
		n := len(frame)
		select {
		case writeQueue <- frame:
			ac.bytesIn.Add(int64(n))
		default:
			// Queue full — drop the frame (L2 congestion, not a fatal error).
			protocol.PutPacketBuf(frame)
		}
	}
}

// --- Agent control methods ---

// SleepAgent sends a sleep command to the agent. The agent disconnects and
// reconnects after the specified duration.
func (m *Manager) SleepAgent(sessionID string, duration time.Duration) error {
	msg, err := protocol.EncodeSleep(int64(duration.Seconds()))
	if err != nil {
		return fmt.Errorf("encode sleep: %w", err)
	}
	err = m.WriteCtrl(sessionID, msg)
	m.auditLog(sessionID, "agent_sleep", fmt.Sprintf("duration=%s, error=%v", duration, err != nil), err == nil)
	return err
}

// UpgradeAgent pushes a new binary to the agent/stager for in-memory execution.
// Uses Ed25519 signing if a key is configured; falls back to unsigned (legacy).
func (m *Manager) UpgradeAgent(sessionID string, binary []byte, args []string) error {
	m.mu.RLock()
	privKey := m.upgradePrivKey
	pubKey := m.upgradePubKey
	m.mu.RUnlock()

	var msg *protocol.Message
	var err error
	if privKey != nil {
		msg, err = protocol.EncodeUpgrade(binary, args, privKey, pubKey)
	} else {
		msg, err = protocol.EncodeUpgradeUnsigned(binary, args)
	}
	if err != nil {
		return fmt.Errorf("encode upgrade: %w", err)
	}
	err = m.WriteCtrl(sessionID, msg)
	m.auditLog(sessionID, "agent_upgrade", fmt.Sprintf("size=%d bytes, error=%v", len(binary), err != nil), err == nil)
	return err
}

// SetUpgradeKey configures the Ed25519 keypair for signing agent upgrades.
func (m *Manager) SetUpgradeKey(privKey crypto_ed25519.PrivateKey, pubKey []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upgradePrivKey = privKey
	m.upgradePubKey = pubKey
}

// --- Network scan methods ---

// ScanSubnet runs a port scan on a CIDR through the given session's yamux.
// Results are stored on the manager and returned. The onFound callback is called
// for each discovered host during the scan (for TUI streaming).
// Existing results are merged by IP — re-scanning the same subnet will update
// known hosts rather than duplicating them.
func (m *Manager) ScanSubnet(ctx context.Context, sessionID, cidr, ports string, onFound func(*discovery.Target)) ([]*discovery.Target, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return nil, fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Mux == nil {
		return nil, fmt.Errorf("session %s has no mux session", sessionID)
	}

	portList := discovery.ParsePortRange(ports)
	scanner := discovery.NewScanner(portList, 2*time.Second, 32)
	scanner.SetDialer(proxy.NewScanSessionDialer(ac.Mux))
	scanner.OnHostFound = onFound

	targets, err := scanner.ScanSubnet(ctx, cidr)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	m.scanResults[sessionID] = targets
	m.mu.Unlock()

	return targets, nil
}

// GetScanResults returns stored scan results for a session.
func (m *Manager) GetScanResults(sessionID string) []*discovery.Target {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.scanResults[sessionID]
}

// ClearScanResults clears stored scan results for a session.
func (m *Manager) ClearScanResults(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.scanResults, sessionID)
}

// SetHostNote sets a user note on a discovered host IP.
func (m *Manager) SetHostNote(ip, note string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if note == "" {
		delete(m.hostNotes, ip)
	} else {
		m.hostNotes[ip] = note
	}
}

// GetHostNote returns the user note for a host IP.
func (m *Manager) GetHostNote(ip string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hostNotes[ip]
}

// GetAllHostNotes returns all host notes.
func (m *Manager) GetAllHostNotes() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[string]string, len(m.hostNotes))
	for k, v := range m.hostNotes {
		cp[k] = v
	}
	return cp
}

// SuggestRoutes analyzes scan results and suggests CIDR routes to add.
func (m *Manager) SuggestRoutes(sessionID string) []string {
	m.mu.RLock()
	results := m.scanResults[sessionID]
	m.mu.RUnlock()

	if len(results) == 0 {
		return nil
	}

	// Group IPs by /24 subnet.
	subnets := make(map[string]int) // "x.x.x" prefix -> count
	for _, t := range results {
		parts := strings.Split(t.IP, ".")
		if len(parts) == 4 {
			prefix := parts[0] + "." + parts[1] + "." + parts[2]
			subnets[prefix]++
		}
	}

	var suggestions []string
	for prefix, count := range subnets {
		if count >= 1 {
			suggestions = append(suggestions, prefix+".0/24")
		}
	}
	sort.Strings(suggestions)
	return suggestions
}

// HasActiveRelay returns true if sessionID has an active or pending "relay"
// listener authorized by the operator for agent-to-agent chaining.
func (m *Manager) HasActiveRelay(sessionID string) bool {
	ac := m.getConn(sessionID)
	if ac == nil {
		return false
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	for _, t := range ac.tunnels {
		if t.Direction == "relay" && (t.Active || t.Pending) {
			return true
		}
	}
	return false
}

// BuildTopology returns an ASCII network topology showing sessions (including
// multi-hop parent-child agent chains), tunnels, and discovered hosts.
func (m *Manager) BuildTopology() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var b strings.Builder
	b.WriteString("[Infrastructure]\n")
	b.WriteString("└── Burrow Server\n")

	if len(m.sessions) == 0 {
		b.WriteString("    └── (no active agents)\n")
		return b.String()
	}

	// Build parent -> sorted children adjacency list.
	children := make(map[string][]string)
	var roots []string
	for sid, ac := range m.sessions {
		parent := ac.Info.ParentSessionID
		if parent == "" || m.sessions[parent] == nil {
			roots = append(roots, sid)
		} else {
			children[parent] = append(children[parent], sid)
		}
	}
	sort.Strings(roots)
	for p := range children {
		sort.Strings(children[p])
	}

	var renderNode func(sid, indent string, isLast bool)
	renderNode = func(sid, indent string, isLast bool) {
		ac := m.sessions[sid]
		branch := "├── "
		childIndent := indent + "│   "
		if isLast {
			branch = "└── "
			childIndent = indent + "    "
		}

		label := ""
		if l, ok := m.labels[ac.Info.ID]; ok && l != "" {
			label = " [" + l + "]"
		}
		tunMark := ""
		if m.tunSession == ac.Info.ID {
			tunMark = " (TUN)"
		}
		tapMark := ""
		if m.tapSession == ac.Info.ID {
			tapMark = " (TAP)"
		}
		relayMark := ""
		if ac.Info.ParentSessionID != "" {
			relayMark = " (chained)"
		}

		b.WriteString(fmt.Sprintf("%s%sAgent %s%s%s%s%s\n",
			indent, branch, ac.Info.Hostname, label, tunMark, tapMark, relayMark))
		b.WriteString(fmt.Sprintf("%sIPs: %s | OS: %s | RTT: %dus\n",
			childIndent, strings.Join(ac.Info.IPs, ", "), ac.Info.OS, ac.rtt.Load()))

		type topoItem struct {
			text string
		}
		var items []topoItem

		ac.mu.RLock()
		for _, t := range ac.tunnels {
			status := "●"
			if !t.Active {
				status = "○"
			}
			items = append(items, topoItem{fmt.Sprintf("tunnel %s %s %s → %s", status, t.Direction, t.ListenAddr, t.RemoteAddr)})
		}
		for cidr := range ac.routes {
			items = append(items, topoItem{fmt.Sprintf("route %s", cidr)})
		}
		ac.mu.RUnlock()

		if results, ok := m.scanResults[ac.Info.ID]; ok && len(results) > 0 {
			subnets := make(map[string][]*discovery.Target)
			for _, t := range results {
				parts := strings.Split(t.IP, ".")
				if len(parts) == 4 {
					prefix := parts[0] + "." + parts[1] + "." + parts[2] + ".0/24"
					subnets[prefix] = append(subnets[prefix], t)
				}
			}
			for subnet, hosts := range subnets {
				items = append(items, topoItem{fmt.Sprintf("subnet [%s] (%d hosts)", subnet, len(hosts))})
				for _, h := range hosts {
					svcs := strings.Join(h.Services, ",")
					if len(svcs) > 30 {
						svcs = svcs[:27] + "..."
					}
					items = append(items, topoItem{fmt.Sprintf("  host %s [%s]", h.IP, svcs)})
				}
			}
		}

		kids := children[sid]
		for j, item := range items {
			itemPrefix := "├── "
			if j == len(items)-1 && len(kids) == 0 {
				itemPrefix = "└── "
			}
			b.WriteString(fmt.Sprintf("%s%s%s\n", childIndent, itemPrefix, item.text))
		}
		for kIdx, kid := range kids {
			renderNode(kid, childIndent, kIdx == len(kids)-1)
		}
	}

	for i, sid := range roots {
		renderNode(sid, "    ", i == len(roots)-1)
	}
	return b.String()
}

// --- SOCKS5 proxy methods ---

// StartSOCKS5 starts a SOCKS5 proxy on the operator's machine that routes
// connections through the given session's yamux mux to the remote agent.
// Optional username/password authentication can be set with StartSOCKS5WithAuth.
func (m *Manager) StartSOCKS5(sessionID, listenAddr string) error {
	return m.StartSOCKS5WithAuth(sessionID, listenAddr, "", "")
}

// StartSOCKS5WithAuth starts a SOCKS5 proxy with optional per-session credentials.
// Empty username disables authentication.
func (m *Manager) StartSOCKS5WithAuth(sessionID, listenAddr, username, password string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Mux == nil {
		return fmt.Errorf("session %s has no mux session", sessionID)
	}

	ac.mu.Lock()
	if ac.socksServer != nil {
		ac.mu.Unlock()
		return fmt.Errorf("SOCKS5 already active on session %s", sessionID)
	}
	cfg := proxy.DefaultConfig()
	cfg.ListenAddr = listenAddr
	cfg.Username = username
	cfg.Password = password
	cfg.Dialer = proxy.NewSessionDialer(ac.Mux)
	cfg.UDPRelay = func(target string, payload []byte) ([]byte, error) {
		return proxy.UDPRelayViaSession(ac.Mux, target, payload, 5*time.Second)
	}

	srv := proxy.NewSOCKS5WithConfig(cfg)
	ctx, cancel := context.WithCancel(context.Background())

	ac.socksServer = srv
	ac.socksCancel = cancel
	ac.mu.Unlock()

	go func() {
		if err := srv.StartWithContext(ctx); err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(m.errLog, "[!] SOCKS5 error on session %s: %v\n", sessionID, err)
			}
		}
	}()

	m.publishEvent(web.EventSOCKS5Start, map[string]string{"id": sessionID, "addr": listenAddr})
	m.auditLog(sessionID, "socks5_start", fmt.Sprintf("addr=%s, auth=%v", listenAddr, username != ""), true)

	return nil
}

// StartSOCKS5Chained starts a SOCKS5 proxy that chains through multiple sessions.
// Traffic flows through each session in order: sessionIDs[0] → [1] → ... → target.
func (m *Manager) StartSOCKS5Chained(sessionIDs []string, listenAddr string) error {
	if len(sessionIDs) == 0 {
		return fmt.Errorf("no sessions specified")
	}
	if len(sessionIDs) == 1 {
		return m.StartSOCKS5(sessionIDs[0], listenAddr)
	}

	var sessions []*mux.Session
	for _, sid := range sessionIDs {
		ac := m.getConn(sid)
		if ac == nil {
			return fmt.Errorf("session %s not found", sid)
		}
		if ac.Mux == nil {
			return fmt.Errorf("session %s has no mux session", sid)
		}
		sessions = append(sessions, ac.Mux)
	}

	firstID := sessionIDs[0]
	ac := m.getConn(firstID)
	if ac == nil {
		return fmt.Errorf("session %s disconnected", firstID)
	}
	ac.mu.Lock()
	if ac.socksServer != nil {
		ac.mu.Unlock()
		return fmt.Errorf("SOCKS5 already active on session %s", firstID)
	}
	cfg := proxy.DefaultConfig()
	cfg.ListenAddr = listenAddr
	cfg.Dialer = proxy.NewChainedSessionDialer(sessions)
	cfg.UDPRelay = func(target string, payload []byte) ([]byte, error) {
		return proxy.UDPRelayViaSession(sessions[len(sessions)-1], target, payload, 5*time.Second)
	}

	srv := proxy.NewSOCKS5WithConfig(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	ac.socksServer = srv
	ac.socksCancel = cancel
	ac.mu.Unlock()

	go func() {
		if err := srv.StartWithContext(ctx); err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(m.errLog, "[!] SOCKS5 chained error: %v\n", err)
			}
		}
	}()

	m.publishEvent(web.EventSOCKS5Start, map[string]string{"id": firstID, "addr": listenAddr})
	m.auditLog(firstID, "socks5_chain_start", fmt.Sprintf("addr=%s, hops=%d", listenAddr, len(sessionIDs)), true)

	return nil
}

// StopSOCKS5 stops the SOCKS5 proxy on the given session.
// srv.Stop() blocks on connWg.Wait() until all active connections finish, so it
// runs in a goroutine to avoid stalling the caller (typically the TUI event loop).
func (m *Manager) StopSOCKS5(sessionID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}

	ac.mu.Lock()
	srv := ac.socksServer
	cancel := ac.socksCancel
	ac.socksServer = nil
	ac.socksCancel = nil
	ac.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		go srv.Stop()
	}
	m.publishEvent(web.EventSOCKS5Stop, map[string]string{"id": sessionID})
	m.auditLog(sessionID, "socks5_stop", "session="+sessionID, true)
	return nil
}

// IsSOCKS5Active returns whether SOCKS5 is active on the given session.
func (m *Manager) IsSOCKS5Active(sessionID string) bool {
	ac := m.getConn(sessionID)
	if ac == nil {
		return false
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.socksServer != nil
}

// SOCKS5Addr returns the SOCKS5 listener address, or empty string if not active.
func (m *Manager) SOCKS5Addr(sessionID string) string {
	ac := m.getConn(sessionID)
	if ac == nil {
		return ""
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if ac.socksServer != nil {
		return ac.socksServer.Addr()
	}
	return ""
}

// HandleSOCKS5Ack consumes an acknowledgement only when it matches the current
// operator-initiated request. It returns false for unsolicited or stale acks.
func (m *Manager) HandleSOCKS5Ack(sessionID, requestID, errStr, actualAddr string) bool {
	ac := m.getConn(sessionID)
	if ac == nil {
		return false
	}
	ac.mu.Lock()
	ch := ac.socksReady
	if ch == nil || requestID == "" || subtle.ConstantTimeCompare([]byte(requestID), []byte(ac.socksRequestID)) != 1 {
		ac.mu.Unlock()
		return false
	}
	ac.socksReady = nil
	ac.socksRequestID = ""
	var ackErr error
	if errStr != "" {
		ac.rsocksAddr = ""
		ac.rsocksGen++
		ackErr = fmt.Errorf("%s", errStr)
	} else if actualAddr == "" {
		ac.rsocksAddr = ""
		ac.rsocksGen++
		ackErr = fmt.Errorf("agent returned an empty reverse SOCKS5 listen address")
	} else {
		ac.rsocksAddr = actualAddr
		ac.rsocksGen++
	}
	ac.mu.Unlock()
	select {
	case ch <- ackErr:
	default:
	}
	return true
}

func newSOCKS5RequestID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate reverse SOCKS5 request ID: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func (m *Manager) SendSOCKS5Start(sessionID, listenAddr string) error {
	return m.SendSOCKS5StartWithAuth(sessionID, listenAddr, "", "")
}

// SendSOCKS5StartWithAuth asks the agent to start a reverse SOCKS5 listener.
// Non-loopback listeners require credentials and use a version-safe protocol
// message that older agents cannot interpret as an unauthenticated request.
func (m *Manager) SendSOCKS5StartWithAuth(sessionID, listenAddr, username, password string) error {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:1080"
	}
	if err := proxy.ValidateSOCKS5ListenAuth(listenAddr, username, password); err != nil {
		return err
	}

	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return fmt.Errorf("session %s has no control stream", sessionID)
	}
	requestID, err := newSOCKS5RequestID()
	if err != nil {
		return err
	}
	payload := &protocol.SOCKS5StartPayload{
		SessionID:  sessionID,
		ListenAddr: listenAddr,
		RequestID:  requestID,
		Username:   username,
		Password:   password,
	}
	var msg *protocol.Message
	if username != "" {
		msg, err = protocol.EncodeSOCKS5StartAuth(payload)
	} else {
		msg, err = protocol.EncodeSOCKS5Start(payload)
	}
	if err != nil {
		return fmt.Errorf("encode socks5 start: %w", err)
	}

	// Record the pending authorization before sending, but do not mark reverse
	// SOCKS5 active until a correlated success acknowledgement consumes it.
	ready := make(chan error, 1)
	ac.mu.Lock()
	if ac.socksReady != nil {
		ac.mu.Unlock()
		return fmt.Errorf("reverse SOCKS5 start already pending on session %s", sessionID)
	}
	ac.socksReady = ready
	ac.socksRequestID = requestID
	ac.mu.Unlock()

	ac.writeMu.Lock()
	ac.mu.RLock()
	pending := ac.socksReady == ready && subtle.ConstantTimeCompare([]byte(requestID), []byte(ac.socksRequestID)) == 1
	ac.mu.RUnlock()
	if !pending {
		ac.writeMu.Unlock()
		return <-ready
	}
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		ac.mu.Lock()
		if ac.socksReady == ready && subtle.ConstantTimeCompare([]byte(requestID), []byte(ac.socksRequestID)) == 1 {
			ac.socksReady = nil
			ac.socksRequestID = ""
		}
		ac.mu.Unlock()
		return err
	}

	// Block until the agent confirms the listener is bound.
	t := time.NewTimer(15 * time.Second)
	defer t.Stop()
	var readyErr error
	select {
	case readyErr = <-ready:
	case <-t.C:
		ac.mu.Lock()
		if ac.socksReady == ready && subtle.ConstantTimeCompare([]byte(requestID), []byte(ac.socksRequestID)) == 1 {
			ac.socksReady = nil
			ac.socksRequestID = ""
			ac.rsocksAddr = ""
			ac.rsocksGen++
			ac.mu.Unlock()
			return fmt.Errorf("reverse SOCKS5 start timed out: agent did not respond in 15s")
		}
		ac.mu.Unlock()
		// A matching acknowledgement or stop consumed the request concurrently
		// with the timer; wait for its buffered result.
		readyErr = <-ready
	}
	if readyErr == nil {
		m.publishEvent(web.EventRsocks5Start, map[string]string{"id": sessionID, "addr": listenAddr})
		m.auditLog(sessionID, "rsocks5_start", "addr="+listenAddr, true)
	}
	return readyErr
}

func (m *Manager) SendSOCKS5Stop(sessionID string) error {
	ac := m.getConn(sessionID)
	if ac == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return fmt.Errorf("session %s has no control stream", sessionID)
	}
	msg, err := protocol.EncodeSOCKS5Stop(&protocol.SOCKS5StopPayload{
		SessionID: sessionID,
	})
	if err != nil {
		return fmt.Errorf("encode socks5 stop: %w", err)
	}
	var ready chan error
	// Keep writeMu held across the state clear so a concurrent SendSOCKS5StartWithAuth
	// cannot write a replacement start before stop clears the prior state.
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	if err == nil {
		// Clear only after confirmed delivery; if write fails, the agent is still
		// running the listener and the server must keep rsocksAddr set so the UI
		// reflects the real state.
		ac.mu.Lock()
		ready = ac.socksReady
		ac.socksReady = nil
		ac.socksRequestID = ""
		ac.rsocksAddr = ""
		ac.rsocksGen++
		ac.mu.Unlock()
	}
	ac.writeMu.Unlock()
	if err == nil {
		if ready != nil {
			select {
			case ready <- fmt.Errorf("reverse SOCKS5 start canceled by stop"):
			default:
			}
		}
		m.publishEvent(web.EventRsocks5Stop, map[string]string{"id": sessionID})
		m.auditLog(sessionID, "rsocks5_stop", "session="+sessionID, true)
	}
	return err
}

// IsReverseSOCKS5Active returns true if reverse SOCKS5 is running on the agent for this session.
func (m *Manager) IsReverseSOCKS5Active(sessionID string) bool {
	_, active := m.ReverseSOCKS5Activation(sessionID)
	return active
}

// ReverseSOCKS5Activation returns the current reverse SOCKS5 activation generation
// and whether reverse SOCKS5 is active for sessionID.
func (m *Manager) ReverseSOCKS5Activation(sessionID string) (uint64, bool) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return 0, false
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if ac.rsocksAddr == "" {
		return 0, false
	}
	return ac.rsocksGen, true
}

// IsReverseSOCKS5ActivationCurrent returns true only if reverse SOCKS5 is still
// active on sessionID with the exact same activation generation gen.
func (m *Manager) IsReverseSOCKS5ActivationCurrent(sessionID string, gen uint64) bool {
	currentGen, active := m.ReverseSOCKS5Activation(sessionID)
	return active && currentGen == gen
}

// ReverseSOCKS5Addr returns the agent-side listen address for reverse SOCKS5, or empty string.
func (m *Manager) ReverseSOCKS5Addr(sessionID string) string {
	ac := m.getConn(sessionID)
	if ac == nil {
		return ""
	}
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.rsocksAddr
}

// tunServerRelay runs the server-side TUN mode relay using ligolo-ng's per-connection
// model. A gvisor netstack intercepts each TCP/UDP connection from the TUN interface
// and routes it through a dedicated yamux stream to the agent, which dials the real
// target. This eliminates the single-stream yamux saturation bug that caused 172s
// disconnects under heavy traffic (e.g., nmap floods).
func (m *Manager) tunServerRelay(ctx context.Context, iface *tun.Interface, ac *AgentConn) {
	// If the relay exits for any reason (netstack failure, iface error, ctx cancel),
	// clean up Manager TUN state so a new TUN session can be started. Without this,
	// a netstack.New failure or an iface.Read error leaves m.tunIface and m.tunSession
	// set permanently, making IsTunActive() return true forever.
	defer func() {
		m.mu.Lock()
		owned := m.tunSession == ac.Info.ID && m.tunIface != nil
		m.mu.Unlock()
		if owned {
			// StopTun acquires its own lock and handles nil-checks; safe to call here.
			_ = m.StopTun(ac.Info.ID)
		}
	}()

	// relayCtx is cancelled by whichever side exits first (read goroutine or outer ctx),
	// so the write loop (ReadPacket) is always unblocked when the read side dies.
	relayCtx, relayCancel := context.WithCancel(ctx)
	defer relayCancel()

	nsLogger := log.New(m.errLog, "", log.LstdFlags)
	ns, err := netstack.New(netstack.Opts{
		DialFunc: tunConnDialer(ac.Mux),
		MTU:      uint32(tun.DefaultMTU),
		Logger:   nsLogger,
	})
	if err != nil {
		fmt.Fprintf(m.errLog, "[!] TUN server netstack: %v\n", err)
		return
	}
	defer ns.Close()

	// ICMP semaphore: limits concurrent tunICMPRelay goroutines to prevent yamux
	// sendCh saturation (capacity 64 frames). Each ICMP goroutine calls sess.Open()
	// which writes a SYN frame; 8 concurrent = 8 frames, well under the limit.
	const maxConcurrentICMP = 8
	icmpSem := make(chan struct{}, maxConcurrentICMP)
	for i := 0; i < maxConcurrentICMP; i++ {
		icmpSem <- struct{}{}
	}

	go func() {
		defer relayCancel() // unblock ReadPacket if iface.Read fails for any reason
		buf := make([]byte, tun.DefaultMTU+64)
		for {
			if relayCtx.Err() != nil {
				return
			}
			n, err := iface.Read(buf)
			if err != nil {
				if relayCtx.Err() == nil {
					fmt.Fprintf(m.errLog, "[!] TUN read: %v\n", err)
				}
				return
			}
			pkt := buf[:n]
			if netstack.IsICMPEchoRequest(pkt) {
				cp := protocol.GetPacketBuf(n)
				copy(cp, pkt)
				select {
				case <-icmpSem:
					go func() {
						defer func() { icmpSem <- struct{}{} }()
						tunICMPRelay(relayCtx, ac.Mux, cp, iface)
					}()
				default:
					protocol.PutPacketBuf(cp) // drop — yamux saturation prevention
				}
				continue
			}
			ns.InjectPacket(pkt)
			ac.bytesOut.Add(int64(n))
		}
	}()

	for {
		pkt, err := ns.ReadPacket(relayCtx)
		if err != nil {
			return
		}
		if _, writeErr := iface.Write(pkt); writeErr != nil {
			protocol.PutPacketBuf(pkt)
			if relayCtx.Err() == nil {
				fmt.Fprintf(m.errLog, "[!] TUN iface write: %v\n", writeErr)
			}
			return
		}
		ac.bytesIn.Add(int64(len(pkt)))
		protocol.PutPacketBuf(pkt)
	}
}

// tunConnDialer returns a DialFunc that opens a per-connection yamux stream with a
// TUNConnectRequest, waits for TUNConnectResponse from the agent, and returns the
// stream ready for bidirectional relay. This is the server side of the per-connection
// protocol that replaces the single raw-IP-packet yamux stream.
func tunConnDialer(sess *mux.Session) func(ctx context.Context, proto, addr string) (net.Conn, error) {
	// Limit concurrent yamux stream setups to prevent sendCh saturation on traffic bursts.
	// Each setup writes ~3 frames (SYN + type byte + ConnectRequest). With 256 concurrent
	// setups = 768 frames queued at peak; sendCh (capacity 64) drains quickly on any
	// working connection. CWT=120s gives ample headroom even if sendCh momentarily backs up.
	// Excess connections are dropped with an immediate error; gvisor sends RST and retries.
	const maxConcurrentSetups = 256
	sem := make(chan struct{}, maxConcurrentSetups)
	for i := 0; i < maxConcurrentSetups; i++ {
		sem <- struct{}{}
	}

	return func(ctx context.Context, proto, addr string) (net.Conn, error) {
		select {
		case <-sem:
		default:
			return nil, fmt.Errorf("tun: setup queue full")
		}
		defer func() { sem <- struct{}{} }()

		stream, err := sess.Open()
		if err != nil {
			return nil, fmt.Errorf("tun: open stream: %w", err)
		}

		// Bound the protocol exchange so a stuck agent doesn't hold a semaphore slot forever.
		_ = stream.SetDeadline(time.Now().Add(10 * time.Second))

		if _, err := stream.Write([]byte{byte(protocol.StreamTUNConn)}); err != nil {
			stream.Close()
			return nil, fmt.Errorf("tun: write stream type: %w", err)
		}
		req := protocol.TUNConnectRequest{Proto: proto, Addr: addr}
		reqData, err := json.Marshal(req)
		if err != nil {
			stream.Close()
			return nil, fmt.Errorf("tun: marshal connect request: %w", err)
		}
		if err := protocol.WriteRawPacket(stream, reqData); err != nil {
			stream.Close()
			return nil, fmt.Errorf("tun: write connect request: %w", err)
		}
		respData, err := protocol.ReadRawPacket(stream)
		if err != nil {
			stream.Close()
			return nil, fmt.Errorf("tun: read connect response: %w", err)
		}
		var resp protocol.TUNConnectResponse
		if err := json.Unmarshal(respData, &resp); err != nil {
			stream.Close()
			return nil, fmt.Errorf("tun: unmarshal connect response: %w", err)
		}
		if resp.Error != "" {
			stream.Close()
			return nil, fmt.Errorf("%s", resp.Error)
		}

		// Clear deadline before handing the stream to the relay goroutine.
		_ = stream.SetDeadline(time.Time{})

		// Wrap UDP connections to preserve datagram boundaries over the yamux stream.
		if req.Proto == "udp4" || req.Proto == "udp" {
			return relay.NewUDPFramedConn(stream), nil
		}
		return stream, nil
	}
}

// tunICMPRelay relays a single ICMP echo request to the agent over a dedicated yamux
// stream. The agent runs HandleICMPEcho (TCP probe) and returns the reply. The reply
// is written back to the TUN interface so the operator's tool sees the response.
func tunICMPRelay(ctx context.Context, sess *mux.Session, pkt []byte, iface *tun.Interface) {
	defer protocol.PutPacketBuf(pkt)
	if len(pkt) < 28 { // 20-byte IP header + 8-byte ICMP header minimum
		return
	}
	dstIP := net.IP(pkt[16:20]).String()

	stream, err := sess.Open()
	if err != nil {
		return
	}
	defer stream.Close()

	// Bound the full ICMP round-trip so a stuck stream doesn't leak goroutine slots.
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := stream.Write([]byte{byte(protocol.StreamTUNConn)}); err != nil {
		return
	}
	req := protocol.TUNConnectRequest{Proto: "icmp", Addr: dstIP}
	reqData, err := json.Marshal(req)
	if err != nil {
		return
	}
	if err := protocol.WriteRawPacket(stream, reqData); err != nil {
		return
	}
	if err := protocol.WriteRawPacket(stream, pkt); err != nil {
		return
	}
	reply, err := protocol.ReadRawPacket(stream)
	if err != nil || len(reply) == 0 {
		return
	}
	defer protocol.PutPacketBuf(reply)
	_, _ = iface.Write(reply)
}

// --- Command Execution ---

// ExecCommand sends a command to the agent and waits for the response.
// Returns the command output or an error. Timeout is 60 seconds.
func (m *Manager) ExecCommand(sessionID, command string) (string, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return "", fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return "", fmt.Errorf("session %s has no control stream", sessionID)
	}

	execID := genID()
	resultCh := make(chan *protocol.ExecResponsePayload, 1)

	ac.mu.Lock()
	if ac.execResults == nil {
		ac.execResults = make(map[string]chan *protocol.ExecResponsePayload)
	}
	ac.execResults[execID] = resultCh
	ac.mu.Unlock()

	defer func() {
		ac.mu.Lock()
		delete(ac.execResults, execID)
		ac.mu.Unlock()
	}()

	req := &protocol.ExecRequestPayload{
		ID:      execID,
		Command: command,
	}
	msg, err := protocol.EncodeExecRequest(req)
	if err != nil {
		return "", fmt.Errorf("encode exec request: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("send exec request: %w", err)
	}

	execTimer := time.NewTimer(5 * time.Minute)
	defer execTimer.Stop()
	select {
	case resp, ok := <-resultCh:
		if !ok || resp == nil {
			m.auditLog(sessionID, "exec_command", "command="+command, false)
			return "", fmt.Errorf("session disconnected")
		}
		if resp.Error != "" {
			m.auditLog(sessionID, "exec_command", "command="+command, false)
			return resp.Output, fmt.Errorf("%s", resp.Error)
		}
		m.auditLog(sessionID, "exec_command", "command="+command, true)
		return resp.Output, nil
	case <-execTimer.C:
		m.auditLog(sessionID, "exec_command", "command="+command, false)
		return "", fmt.Errorf("exec timeout after 5m")
	}
}

// HandleExecResponse routes an exec response to the waiting caller.
func (m *Manager) HandleExecResponse(sessionID string, resp *protocol.ExecResponsePayload) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.RLock()
	ch, ok := ac.execResults[resp.ID]
	ac.mu.RUnlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

// --- File Transfer ---

// DownloadFile sends a file download request to the agent and waits for the response.
// Returns the file data or an error. Timeout is 120 seconds.
func (m *Manager) DownloadFile(sessionID, filePath string) (*protocol.FileDownloadResponsePayload, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return nil, fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return nil, fmt.Errorf("session %s has no control stream", sessionID)
	}

	dlID := genID()
	resultCh := make(chan *protocol.FileDownloadResponsePayload, 1)

	ac.mu.Lock()
	if ac.downloadResults == nil {
		ac.downloadResults = make(map[string]chan *protocol.FileDownloadResponsePayload)
	}
	ac.downloadResults[dlID] = resultCh
	ac.mu.Unlock()

	defer func() {
		ac.mu.Lock()
		delete(ac.downloadResults, dlID)
		ac.mu.Unlock()
	}()

	req := &protocol.FileDownloadRequestPayload{
		ID:       dlID,
		FilePath: filePath,
	}
	msg, err := protocol.EncodeFileDownloadRequest(req)
	if err != nil {
		return nil, fmt.Errorf("encode file download request: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("send file download request: %w", err)
	}

	dlTimer := time.NewTimer(120 * time.Second)
	defer dlTimer.Stop()
	select {
	case resp, ok := <-resultCh:
		if !ok || resp == nil {
			m.auditLog(sessionID, "file_download", "path="+filePath, false)
			return nil, fmt.Errorf("session disconnected")
		}
		if resp.Error != "" {
			m.auditLog(sessionID, "file_download", "path="+filePath, false)
			return resp, fmt.Errorf("%s", resp.Error)
		}
		m.auditLog(sessionID, "file_download", "path="+filePath, true)
		return resp, nil
	case <-dlTimer.C:
		m.auditLog(sessionID, "file_download", "path="+filePath, false)
		return nil, fmt.Errorf("file download timeout after 120s")
	}
}

// HandleDownloadResponse routes a file download response to the waiting caller.
func (m *Manager) HandleDownloadResponse(sessionID string, resp *protocol.FileDownloadResponsePayload) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.RLock()
	ch, ok := ac.downloadResults[resp.ID]
	ac.mu.RUnlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

// UploadFile sends a file upload request to the agent and waits for the response.
// Returns the response or an error. Timeout is 120 seconds.
func (m *Manager) UploadFile(sessionID, filePath string, data []byte) (*protocol.FileUploadResponsePayload, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return nil, fmt.Errorf("session %s not found", sessionID)
	}
	if ac.Ctrl == nil {
		return nil, fmt.Errorf("session %s has no control stream", sessionID)
	}

	ulID := genID()
	resultCh := make(chan *protocol.FileUploadResponsePayload, 1)

	ac.mu.Lock()
	if ac.uploadResults == nil {
		ac.uploadResults = make(map[string]chan *protocol.FileUploadResponsePayload)
	}
	ac.uploadResults[ulID] = resultCh
	ac.mu.Unlock()

	defer func() {
		ac.mu.Lock()
		delete(ac.uploadResults, ulID)
		ac.mu.Unlock()
	}()

	req := &protocol.FileUploadRequestPayload{
		ID:       ulID,
		FilePath: filePath,
		Data:     data,
	}
	msg, err := protocol.EncodeFileUploadRequest(req)
	if err != nil {
		return nil, fmt.Errorf("encode file upload request: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(msg)
	ac.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("send file upload request: %w", err)
	}

	ulTimer := time.NewTimer(120 * time.Second)
	defer ulTimer.Stop()
	select {
	case resp, ok := <-resultCh:
		if !ok || resp == nil {
			m.auditLog(sessionID, "file_upload", "path="+filePath, false)
			return nil, fmt.Errorf("session disconnected")
		}
		if resp.Error != "" {
			m.auditLog(sessionID, "file_upload", "path="+filePath, false)
			return resp, fmt.Errorf("%s", resp.Error)
		}
		m.auditLog(sessionID, "file_upload", "path="+filePath, true)
		return resp, nil
	case <-ulTimer.C:
		m.auditLog(sessionID, "file_upload", "path="+filePath, false)
		return nil, fmt.Errorf("file upload timeout after 120s")
	}
}

// HandleUploadResponse routes a file upload response to the waiting caller.
func (m *Manager) HandleUploadResponse(sessionID string, resp *protocol.FileUploadResponsePayload) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.RLock()
	ch, ok := ac.uploadResults[resp.ID]
	ac.mu.RUnlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

// UploadFileChunked uploads a file in chunks to avoid the 120s single-message timeout.
// The file is split into 64KB chunks sent via the chunked upload protocol.
// The agent must support MsgFileUploadStart/Chunk/ChunkAck/Complete to use this.
func (m *Manager) UploadFileChunked(sessionID, filePath string, data []byte) (*protocol.FileUploadCompletePayload, error) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return nil, fmt.Errorf("session %s not connected", sessionID)
	}
	if ac.Ctrl == nil {
		return nil, fmt.Errorf("session %s has no control stream", sessionID)
	}

	const chunkSize = 64 * 1024 // 64KB chunks
	id := genID()

	// Send start message
	startMsg, err := protocol.EncodeFileUploadStart(&protocol.FileUploadStartPayload{
		ID:        id,
		FilePath:  filePath,
		TotalSize: int64(len(data)),
	})
	if err != nil {
		return nil, fmt.Errorf("encode upload start: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(startMsg)
	ac.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("send upload start: %w", err)
	}

	// Send chunks with ACK-based flow control
	uploadTimer := time.NewTimer(10 * time.Minute)
	defer uploadTimer.Stop()

	for offset := 0; offset < len(data); offset += chunkSize {
		end := offset + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		chunkIdx := int32(offset / chunkSize)

		chunkMsg, err := protocol.EncodeFileUploadChunk(&protocol.FileUploadChunkPayload{
			ID:       id,
			ChunkIdx: chunkIdx,
			Data:     chunk,
		})
		if err != nil {
			return nil, fmt.Errorf("encode chunk %d: %w", chunkIdx, err)
		}
		ac.writeMu.Lock()
		err = ac.writeCtrlMsg(chunkMsg)
		ac.writeMu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("send chunk %d: %w", chunkIdx, err)
		}

		// Wait for ACK or timeout
		select {
		case <-uploadTimer.C:
			m.auditLog(sessionID, "file_upload_chunked", "path="+filePath, false)
			return nil, fmt.Errorf("chunked upload timeout after 10m")
		default:
			// ACKs arrive asynchronously via HandleUploadChunkAck — we don't block per-chunk
			// because the agent may batch ACKs. The final Complete message is the real confirmation.
		}
	}

	// Register result channel BEFORE sending complete message so a fast agent
	// response cannot arrive before the channel is registered.
	resultCh := make(chan *protocol.FileUploadCompletePayload, 1)
	ac.mu.Lock()
	if ac.chunkedUploadResults == nil {
		ac.chunkedUploadResults = make(map[string]chan *protocol.FileUploadCompletePayload)
	}
	ac.chunkedUploadResults[id] = resultCh
	ac.mu.Unlock()

	// Send complete message
	completeMsg, err := protocol.EncodeFileUploadComplete(&protocol.FileUploadCompletePayload{
		ID:   id,
		Size: int64(len(data)),
	})
	if err != nil {
		ac.mu.Lock()
		delete(ac.chunkedUploadResults, id)
		ac.mu.Unlock()
		return nil, fmt.Errorf("encode upload complete: %w", err)
	}
	ac.writeMu.Lock()
	err = ac.writeCtrlMsg(completeMsg)
	ac.writeMu.Unlock()
	if err != nil {
		ac.mu.Lock()
		delete(ac.chunkedUploadResults, id)
		ac.mu.Unlock()
		m.auditLog(sessionID, "file_upload_chunked", "path="+filePath, false)
		return nil, fmt.Errorf("send upload complete: %w", err)
	}

	// Wait for final response
	select {
	case resp, ok := <-resultCh:
		ac.mu.Lock()
		delete(ac.chunkedUploadResults, id)
		ac.mu.Unlock()
		if !ok || resp == nil {
			m.auditLog(sessionID, "file_upload_chunked", "path="+filePath, false)
			return nil, fmt.Errorf("session disconnected")
		}
		if resp.Error != "" {
			m.auditLog(sessionID, "file_upload_chunked", "path="+filePath, false)
			return resp, fmt.Errorf("%s", resp.Error)
		}
		m.auditLog(sessionID, "file_upload_chunked", "path="+filePath, true)
		return resp, nil
	case <-uploadTimer.C:
		ac.mu.Lock()
		delete(ac.chunkedUploadResults, id)
		ac.mu.Unlock()
		m.auditLog(sessionID, "file_upload_chunked", "path="+filePath, false)
		return nil, fmt.Errorf("chunked upload timeout after 10m")
	}
}

// HandleUploadChunkAck routes a chunk ACK to the waiting caller (if any).
func (m *Manager) HandleUploadChunkAck(sessionID string, resp *protocol.FileUploadChunkAckPayload) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	// Currently ACKs are fire-and-forget on the server side.
	// The final Complete response is the authoritative confirmation.
	_ = resp
}

// HandleUploadComplete routes a chunked upload completion response to the waiting caller.
func (m *Manager) HandleUploadComplete(sessionID string, resp *protocol.FileUploadCompletePayload) {
	ac := m.getConn(sessionID)
	if ac == nil {
		return
	}
	ac.mu.RLock()
	ch, ok := ac.chunkedUploadResults[resp.ID]
	ac.mu.RUnlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

// Issue 7: Session timeout constants
const (
	DefaultSessionTimeout  = 24 * time.Hour  // sessions expire after 24h of inactivity
	SessionCleanupInterval = 5 * time.Minute // check for expired sessions every 5min
)

// Issue 8: Audit logging
type AuditEntry struct {
	Timestamp string `json:"timestamp"`
	SessionID string `json:"session_id,omitempty"`
	Action    string `json:"action"`
	Details   string `json:"details,omitempty"`
	Success   bool   `json:"success"`
}

// AuditLogger writes audit entries to a file
type AuditLogger struct {
	mu   sync.Mutex
	file *os.File
}

// NewAuditLogger creates an audit logger writing to the given path
func NewAuditLogger(path string) (*AuditLogger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &AuditLogger{file: f}, nil
}

// Log writes an audit entry
func (a *AuditLogger) Log(entry AuditEntry) {
	if a == nil || a.file == nil {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	data, _ := json.Marshal(entry)
	if data != nil {
		a.file.Write(append(data, '\n')) //nolint:errcheck
	}
}

// Close closes the audit log file
func (a *AuditLogger) Close() error {
	if a == nil || a.file == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.file.Close()
}
