package web

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/discovery"
	"github.com/loudmumble/burrow/internal/httptunnel"
	"github.com/loudmumble/burrow/internal/operator"
	"github.com/loudmumble/burrow/internal/protocol"
	"github.com/loudmumble/burrow/internal/proxy"
)

// SessionInfo describes an agent session for the dashboard.
type SessionInfo struct {
	ID            string   `json:"id"`
	Hostname      string   `json:"hostname"`
	OS            string   `json:"os"`
	IPs           []string `json:"ips"`
	Active        bool     `json:"active"`
	CreatedAt     string   `json:"created_at"`
	Tunnels       int      `json:"tunnel_count"`
	Routes        int      `json:"route_count"`
	BytesIn       int64    `json:"bytes_in"`
	BytesOut      int64    `json:"bytes_out"`
	TunActive     bool     `json:"tun_active"`
	TunIface      string   `json:"tun_iface,omitempty"`
	TapActive     bool     `json:"tap_active"`
	SocksAddr     string   `json:"socks_addr,omitempty"`
	RsocksAddr    string   `json:"rsocks_addr,omitempty"`
	Label         string   `json:"label,omitempty"`
	Transport     string   `json:"transport,omitempty"`
	AgentVersion  string   `json:"agent_version,omitempty"`
	PID           int      `json:"pid,omitempty"`
	SocksActive   int64    `json:"socks_active_conns"`
	SocksBytesIn    int64    `json:"socks_bytes_in"`
	SocksBytesOut   int64    `json:"socks_bytes_out"`
	RTTMicros       int64    `json:"rtt_us"`
	ParentSessionID string   `json:"parent_session_id,omitempty"`
}

// TunnelInfo describes a tunnel for the dashboard.
type TunnelInfo struct {
	ID         string `json:"id"`
	SessionID  string `json:"session_id"`
	Direction  string `json:"direction"`
	ListenAddr string `json:"listen_addr"`
	RemoteAddr string `json:"remote_addr"`
	Protocol   string `json:"protocol"`
	Active     bool   `json:"active"`
	Pending    bool   `json:"pending,omitempty"`
	Error      string `json:"error,omitempty"`
	BytesIn    int64  `json:"bytes_in"`
	BytesOut   int64  `json:"bytes_out"`
}

// RouteInfo describes a network route for the dashboard.
type RouteInfo struct {
	CIDR      string `json:"cidr"`
	SessionID string `json:"session_id"`
	Active    bool   `json:"active"`
}

// ListenerInfo describes an active transport listener.
type ListenerInfo struct {
	ID        string `json:"id"`
	Transport string `json:"transport"`
	Addr      string `json:"addr"`
	TLS       bool   `json:"tls"`
	MTLS      bool   `json:"mtls"`
	CreatedAt string `json:"created_at"`
}

// ListenerProvider is the interface the web API uses to manage transport listeners.
type ListenerProvider interface {
	AddListener(transportName, addr string, useTLS, mtls bool) (ListenerInfo, error)
	RemoveListener(id string) error
	ListListeners() []ListenerInfo
	RefreshListeners() error // recreate existing listeners with current mTLS config
	EnableMTLS(ca *certgen.CABundle, tokenVerifier auth.Verifier, tokenPath string)
	RotateToken(gracePeriod time.Duration) error
}

// PayloadGenConfig is the request body for POST /api/payload/gen.
type PayloadGenConfig struct {
	Transport string `json:"transport"`
	Server    string `json:"server"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Expiry    string `json:"expiry"`
	UseGarble bool   `json:"use_garble"`
	Output    string `json:"output,omitempty"` // suggested output filename; empty = auto
}

// PayloadGenerator is the interface used by the web API to generate agent payloads.
type PayloadGenerator interface {
	GenerateAgent(cfg PayloadGenConfig) (filename string, data []byte, err error)
}

// SessionProvider is the interface the web API uses to query session state.
// It is implemented by session.Manager so the web package has no direct dependency.
type SessionProvider interface {
	ListSessions() []SessionInfo
	GetSession(id string) (SessionInfo, bool)
	GetTunnels(sessionID string) []TunnelInfo
	GetRoutes(sessionID string) []RouteInfo
	AddTunnel(sessionID, direction, listen, remote, proto string) (TunnelInfo, error)
	AddReverseTunnel(sessionID, listen, remote, proto string) (TunnelInfo, error)
	RemoveTunnel(sessionID, tunnelID string) error
	StopTunnel(sessionID, tunnelID string) error
	StartTunnel(sessionID, tunnelID string) error
	AddRoute(sessionID, cidr string) (RouteInfo, error)
	RemoveRoute(sessionID, cidr string) error
	StartTun(sessionID string) error
	StopTun(sessionID string) error
	IsTunActive(sessionID string) bool
	GetTunInfo(sessionID string) (ifaceName, magicIP string)
	StartTap(sessionID, tapCIDR, agentIface string, relayPorts []protocol.RelayPortMapping) error
	StopTap(sessionID string) error
	IsTapActive(sessionID string) bool
	IsSOCKS5Active(sessionID string) bool
	SOCKS5Addr(sessionID string) string
	StartSOCKS5(sessionID, listenAddr string) error
	StartSOCKS5WithAuth(sessionID, listenAddr, username, password string) error
	StartSOCKS5Chained(sessionIDs []string, listenAddr string) error
	StopSOCKS5(sessionID string) error
	IsReverseSOCKS5Active(sessionID string) bool
	ReverseSOCKS5Addr(sessionID string) string
	SendSOCKS5Start(sessionID, listenAddr string) error
	SendSOCKS5StartWithAuth(sessionID, listenAddr, username, password string) error
	SendSOCKS5Stop(sessionID string) error
	KillAgent(sessionID string) error
	KillSession(sessionID string) error
	ExecCommand(sessionID, command string) (string, error)
	DownloadFile(sessionID, filePath string) (*protocol.FileDownloadResponsePayload, error)
	UploadFile(sessionID, filePath string, data []byte) (*protocol.FileUploadResponsePayload, error)
	UploadFileChunked(sessionID, filePath string, data []byte) (*protocol.FileUploadCompletePayload, error)
	// v4.0 additions
	SleepAgent(sessionID string, d time.Duration) error
	UpgradeAgent(sessionID string, binary []byte, args []string) error
	BuildTopology() string
	SetLabel(sessionID, label string)
	GetLabel(sessionID string) string
	ScanSubnet(ctx context.Context, sessionID, cidr, ports string, onFound func(*discovery.Target)) ([]*discovery.Target, error)
	GetScanResults(sessionID string) []*discovery.Target
	ClearScanResults(sessionID string)
	SuggestRoutes(sessionID string) []string
	GetAllHostNotes() map[string]string
	SetHostNote(ip, note string)
	GetHostNote(ip string) string
}

type operatorCtxKeyType struct{}

var operatorCtxKey = operatorCtxKeyType{}

func operatorFromRequest(r *http.Request) *operator.Operator {
	if op, ok := r.Context().Value(operatorCtxKey).(*operator.Operator); ok && op != nil {
		return op
	}
	return &operator.Operator{Name: "admin", Role: operator.RoleAdmin}
}

// apiHandler holds references needed by all REST handlers.
type apiHandler struct {
	provider          SessionProvider
	listenerMgr       ListenerProvider
	payloadGen        PayloadGenerator
	apiToken          string
	tunnelClients     *httptunnel.TunnelClientManager
	certDir           string
	operators         *operator.Registry
	serverFingerprint string
	// Issue 3: Rate limiting per endpoint category
	rateLimiterAPI   *rate.Limiter // general API: 100 req/s
	rateLimiterShell *rate.Limiter // shell/exec: 20 req/s
	rateLimiterCmd   *rate.Limiter // command execution: 5 req/s
}

// writeJSON marshals v as JSON and writes it with the correct content type.
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// writeError writes a JSON error response.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// rateLimitMiddleware wraps a handler with a token-bucket rate limiter.
func (h *apiHandler) rateLimitMiddleware(lim *rate.Limiter, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if lim != nil && !lim.Allow() {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	}
}

// authenticatedRateLimit authenticates requests before charging shared
// endpoint capacity, so invalid callers cannot exhaust authenticated capacity.
func (h *apiHandler) authenticatedRateLimit(lim *rate.Limiter, next http.Handler) http.HandlerFunc {
	return h.AuthMiddleware(h.rateLimitMiddleware(lim, next))
}

// extractSessionIDFromPath extracts {id} from /api/sessions/{id}... paths.
func extractSessionIDFromPath(path string) string {
	const prefix = "/api/sessions/"
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" || strings.HasPrefix(rest, "socks5-chain") {
		return ""
	}
	id, _, _ := strings.Cut(rest, "/")
	return id
}

func (h *apiHandler) AuthMiddleware(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.apiToken == "" && (h.operators == nil || len(h.operators.ListOperators()) == 0) {
			writeError(w, http.StatusUnauthorized, "API authentication not configured")
			return
		}

		// Limit request body size on non-upload/upgrade endpoints to prevent OOM DoS.
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			maxBytes := int64(2 << 20) // 2 MB default
			if strings.HasSuffix(r.URL.Path, "/upload") ||
				strings.HasSuffix(r.URL.Path, "/upload-chunk") ||
				strings.HasSuffix(r.URL.Path, "/upload-chunked") ||
				strings.HasSuffix(r.URL.Path, "/upgrade") {
				maxBytes = 64 << 20 // 64 MB for file/binary transfers
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}

		authHeader := r.Header.Get("Authorization")
		token := ""

		if authHeader != "" {
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) == 2 && strings.ToLower(parts[0]) == "bearer" {
				token = parts[1]
			}
		}

		// Fallback to query param ONLY for EventSource (SSE) which cannot send custom headers
		if token == "" && r.URL.Path == "/api/events" {
			token = r.URL.Query().Get("token")
		}

		if token == "" {
			writeError(w, http.StatusUnauthorized, "missing authorization header or token")
			return
		}

		// Authenticate against primary admin token or multi-operator registry.
		var op *operator.Operator
		if h.apiToken != "" && len(token) == len(h.apiToken) && hmac.Equal([]byte(token), []byte(h.apiToken)) {
			op = &operator.Operator{Name: "admin", Role: operator.RoleAdmin}
		} else if h.operators != nil {
			op = h.operators.Authenticate(token)
		}
		if op == nil {
			writeError(w, http.StatusUnauthorized, "invalid API token")
			return
		}

		// Enforce RBAC: read-only roles (observer/viewer) cannot issue mutating requests.
		isMutating := r.Method != http.MethodGet && r.Method != http.MethodHead
		if isMutating && !op.Role.CanWrite() {
			writeError(w, http.StatusForbidden, "insufficient role: read-only")
			return
		}

		// Enforce session lock ownership on mutating session actions (except /lock itself).
		if isMutating && h.operators != nil && !strings.HasSuffix(r.URL.Path, "/lock") {
			if sid := extractSessionIDFromPath(r.URL.Path); sid != "" {
				if holder := h.operators.SessionLockedBy(sid); holder != "" && holder != op.Name && !op.Role.IsAdmin() {
					writeError(w, http.StatusConflict, fmt.Sprintf("session %s is locked by %s", sid, holder))
					return
				}
			}
		}

		if isMutating && h.operators != nil {
			h.operators.Log(op.Name, r.Method, r.URL.Path, "")
		}

		ctx := context.WithValue(r.Context(), operatorCtxKey, op)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// registerAPIRoutes wires all REST endpoints with a fresh operator registry.
func registerAPIRoutes(mux *http.ServeMux, provider SessionProvider, listenerMgr ListenerProvider, payloadGen PayloadGenerator, apiToken string, tunnelMgr *httptunnel.TunnelClientManager, certDir string) {
	registerAPIRoutesWithOperators(mux, provider, listenerMgr, payloadGen, apiToken, tunnelMgr, certDir, operator.NewRegistry())
}

// registerAPIRoutesWithOperators wires all REST endpoints into the given mux.
func registerAPIRoutesWithOperators(mux *http.ServeMux, provider SessionProvider, listenerMgr ListenerProvider, payloadGen PayloadGenerator, apiToken string, tunnelMgr *httptunnel.TunnelClientManager, certDir string, operators *operator.Registry) {
	registerAPIRoutesFull(mux, provider, listenerMgr, payloadGen, apiToken, tunnelMgr, certDir, operators, "")
}

// registerAPIRoutesFull wires all REST endpoints including server metadata.
func registerAPIRoutesFull(mux *http.ServeMux, provider SessionProvider, listenerMgr ListenerProvider, payloadGen PayloadGenerator, apiToken string, tunnelMgr *httptunnel.TunnelClientManager, certDir string, operators *operator.Registry, fingerprint string) {
	if operators == nil {
		operators = operator.NewRegistry()
	}
	h := &apiHandler{
		provider:          provider,
		listenerMgr:       listenerMgr,
		payloadGen:        payloadGen,
		apiToken:          apiToken,
		tunnelClients:     tunnelMgr,
		certDir:           certDir,
		operators:         operators,
		serverFingerprint: certgen.ShortFingerprint(fingerprint),
	}

	// Initialize rate limiters BEFORE registering routes
	h.rateLimiterAPI = rate.NewLimiter(rate.Limit(100), 200)
	h.rateLimiterShell = rate.NewLimiter(rate.Limit(20), 40)
	h.rateLimiterCmd = rate.NewLimiter(rate.Limit(5), 10)

	mux.HandleFunc("GET /api/info", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getServerInfo)))
	mux.HandleFunc("GET /api/sessions", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listSessions)))
	mux.HandleFunc("GET /api/sessions/{id}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getSession)))
	mux.HandleFunc("GET /api/sessions/{id}/tunnels", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getTunnels)))
	mux.HandleFunc("POST /api/sessions/{id}/tunnels", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.addTunnel)))
	mux.HandleFunc("POST /api/sessions/{id}/tunnels/reverse", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.addReverseTunnel)))
	mux.HandleFunc("DELETE /api/sessions/{id}/tunnels/{tid}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.removeTunnel)))
	mux.HandleFunc("GET /api/sessions/{id}/routes", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getRoutes)))
	mux.HandleFunc("POST /api/sessions/{id}/routes", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.addRoute)))
	mux.HandleFunc("DELETE /api/sessions/{id}/routes/{cidr}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.removeRoute)))
	mux.HandleFunc("POST /api/sessions/{id}/tun", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startTun)))
	mux.HandleFunc("DELETE /api/sessions/{id}/tun", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.stopTun)))
	mux.HandleFunc("POST /api/sessions/{id}/tunnels/{tid}/stop", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.stopTunnel)))
	mux.HandleFunc("POST /api/sessions/{id}/tunnels/{tid}/start", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startTunnel)))
	mux.HandleFunc("POST /api/sessions/{id}/socks5", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startSOCKS5)))
	mux.HandleFunc("DELETE /api/sessions/{id}/socks5", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.stopSOCKS5)))
	mux.HandleFunc("POST /api/sessions/socks5-chain", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startSOCKS5Chained)))
	mux.HandleFunc("POST /api/sessions/{id}/rsocks5", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startReverseSOCKS5)))
	mux.HandleFunc("DELETE /api/sessions/{id}/rsocks5", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.stopReverseSOCKS5)))
	mux.HandleFunc("DELETE /api/sessions/{id}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.killSession)))
	mux.HandleFunc("POST /api/sessions/{id}/kill", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.killAgent)))
	mux.HandleFunc("POST /api/sessions/{id}/exec", h.authenticatedRateLimit(h.rateLimiterCmd, http.HandlerFunc(h.execCommand)))
	mux.HandleFunc("POST /api/sessions/{id}/download", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.downloadFile)))
	mux.HandleFunc("POST /api/sessions/{id}/upload", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.uploadFile)))
	mux.HandleFunc("POST /api/sessions/{id}/upload-chunked", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.uploadFileChunked)))
	// v4.0 endpoints
	mux.HandleFunc("POST /api/sessions/{id}/sleep", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.sleepAgent)))
	mux.HandleFunc("GET /api/topology", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.topology)))
	mux.HandleFunc("POST /api/sessions/{id}/tap", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startTap)))
	mux.HandleFunc("DELETE /api/sessions/{id}/tap", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.stopTap)))
	mux.HandleFunc("POST /api/sessions/{id}/scan", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.scanSubnet)))
	mux.HandleFunc("GET /api/sessions/{id}/scan", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getScanResults)))
	mux.HandleFunc("GET /api/sessions/{id}/label", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getLabel)))
	mux.HandleFunc("PUT /api/sessions/{id}/label", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.setLabel)))
	mux.HandleFunc("DELETE /api/sessions/{id}/scan", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.clearScanResults)))
	mux.HandleFunc("GET /api/sessions/{id}/scan/suggest", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.suggestRoutes)))
	mux.HandleFunc("GET /api/hosts", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getAllHostNotes)))
	mux.HandleFunc("POST /api/hosts/{ip}/note", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.setHostNote)))
	mux.HandleFunc("GET /api/hosts/{ip}/note", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getHostNote)))
	mux.HandleFunc("POST /api/sessions/{id}/upgrade", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.upgradeAgent)))

	mux.HandleFunc("GET /api/tunnel-clients", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listTunnelClients)))
	mux.HandleFunc("POST /api/tunnel-clients", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.startTunnelClient)))
	mux.HandleFunc("DELETE /api/tunnel-clients/{id}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.stopTunnelClient)))

	// Profile endpoints
	mux.HandleFunc("GET /api/profiles", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listProfiles)))
	mux.HandleFunc("POST /api/profiles/{name}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.saveProfile)))
	mux.HandleFunc("DELETE /api/profiles/{name}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.deleteProfile)))
	mux.HandleFunc("POST /api/sessions/{id}/profiles/{name}/load", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.loadProfile)))

	// Transport listener endpoints
	mux.HandleFunc("GET /api/listeners", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listListeners)))
	mux.HandleFunc("POST /api/listeners", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.addListener)))
	mux.HandleFunc("DELETE /api/listeners/{id}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.removeListener)))

	// Dynamic payload generation
	mux.HandleFunc("POST /api/payload/gen", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.genPayload)))

	// Auth endpoints
	mux.HandleFunc("POST /api/auth/rotate", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.rotateToken)))

	// Multi-operator RBAC, session locks, shared loot, and audit endpoints
	mux.HandleFunc("GET /api/operators", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listOperators)))
	mux.HandleFunc("POST /api/operators", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.addOperator)))
	mux.HandleFunc("DELETE /api/operators/{name}", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.removeOperator)))
	mux.HandleFunc("GET /api/sessions/{id}/lock", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.getSessionLock)))
	mux.HandleFunc("POST /api/sessions/{id}/lock", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.lockSession)))
	mux.HandleFunc("DELETE /api/sessions/{id}/lock", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.unlockSession)))
	mux.HandleFunc("GET /api/loot", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listLoot)))
	mux.HandleFunc("POST /api/loot", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.addLoot)))
	mux.HandleFunc("GET /api/audit", h.authenticatedRateLimit(h.rateLimiterAPI, http.HandlerFunc(h.listAudit)))
}

// getServerInfo returns basic server metadata including the 4-byte TLS
// certificate fingerprint (e.g. "AB:CD:EF:01") for WebUI display and copy/paste.
func (h *apiHandler) getServerInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"fingerprint": certgen.ShortFingerprint(h.serverFingerprint),
	})
}

// ── Profile persistence ───────────────────────────────────────────────────────

// ProfileEntry describes a single tunnel within a named profile.
// The on-disk format is identical to the TUI's profileEntry so both share
// the same ~/.burrow/profiles.json file.
type ProfileEntry struct {
	Direction  string `json:"direction"`
	ListenAddr string `json:"listen_addr"`
	RemoteAddr string `json:"remote_addr"`
	Protocol   string `json:"protocol"`
}

// profilesMu serialises concurrent API reads/writes to profiles.json.
var profilesMu sync.Mutex

func apiProfilePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".burrow", "profiles.json")
}

// apiReadProfiles reads and parses profiles.json. Caller must hold profilesMu.
func apiReadProfiles() (map[string][]ProfileEntry, error) {
	data, err := os.ReadFile(apiProfilePath())
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string][]ProfileEntry), nil
		}
		return nil, fmt.Errorf("read profiles: %w", err)
	}
	var profiles map[string][]ProfileEntry
	if err := json.Unmarshal(data, &profiles); err != nil {
		return nil, fmt.Errorf("parse profiles: %w", err)
	}
	return profiles, nil
}

// apiWriteProfiles serialises profiles back to disk. Caller must hold profilesMu.
func apiWriteProfiles(profiles map[string][]ProfileEntry) error {
	path := apiProfilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create profile dir: %w", err)
	}
	data, err := json.MarshalIndent(profiles, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profiles: %w", err)
	}
	return os.WriteFile(path, data, 0600)
}

// GET /api/profiles
// Returns all saved profiles as {"name": [entries...]}.
func (h *apiHandler) listProfiles(w http.ResponseWriter, r *http.Request) {
	profilesMu.Lock()
	profiles, err := apiReadProfiles()
	profilesMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Return a sorted list of profile summaries for ergonomic API consumption.
	type profileSummary struct {
		Name    string         `json:"name"`
		Tunnels []ProfileEntry `json:"tunnels"`
	}
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	result := make([]profileSummary, 0, len(names))
	for _, n := range names {
		result = append(result, profileSummary{Name: n, Tunnels: profiles[n]})
	}
	writeJSON(w, http.StatusOK, result)
}

// POST /api/profiles/{name}
// Body: array of ProfileEntry. Creates or replaces the named profile.
func (h *apiHandler) saveProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "profile name is required")
		return
	}

	var entries []ProfileEntry
	if err := json.NewDecoder(r.Body).Decode(&entries); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: expected array of tunnel entries")
		return
	}

	profilesMu.Lock()
	defer profilesMu.Unlock()
	profiles, err := apiReadProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	profiles[name] = entries
	if err := apiWriteProfiles(profiles); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"name": name, "tunnels": entries})
}

// DELETE /api/profiles/{name}
func (h *apiHandler) deleteProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "profile name is required")
		return
	}

	profilesMu.Lock()
	defer profilesMu.Unlock()
	profiles, err := apiReadProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, ok := profiles[name]; !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("profile %q not found", name))
		return
	}
	delete(profiles, name)
	if err := apiWriteProfiles(profiles); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/sessions/{id}/profiles/{name}/load
// Applies all tunnels in the named profile to the given session.
// Continues past individual tunnel errors; reports a partial-failure summary.
func (h *apiHandler) loadProfile(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	name := r.PathValue("name")

	if _, ok := h.provider.GetSession(sessionID); !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}

	profilesMu.Lock()
	profiles, err := apiReadProfiles()
	profilesMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	entries, ok := profiles[name]
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("profile %q not found", name))
		return
	}

	type tunnelResult struct {
		Entry TunnelInfo `json:"tunnel,omitempty"`
		Error string     `json:"error,omitempty"`
	}
	results := make([]tunnelResult, 0, len(entries))
	for _, e := range entries {
		proto := e.Protocol
		if proto == "" {
			proto = "tcp"
		}
		ti, err := h.provider.AddTunnel(sessionID, e.Direction, e.ListenAddr, e.RemoteAddr, proto)
		if err != nil {
			results = append(results, tunnelResult{Error: fmt.Sprintf("%s: %v", e.ListenAddr, err)})
		} else {
			results = append(results, tunnelResult{Entry: ti})
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"profile": name,
		"results": results,
	})
}

func (h *apiHandler) listSessions(w http.ResponseWriter, r *http.Request) {
	sessions := h.provider.ListSessions()
	if sessions == nil {
		sessions = []SessionInfo{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (h *apiHandler) getSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, ok := h.provider.GetSession(id)
	if !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (h *apiHandler) getTunnels(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tunnels := h.provider.GetTunnels(id)
	if tunnels == nil {
		tunnels = []TunnelInfo{}
	}
	writeJSON(w, http.StatusOK, tunnels)
}

func (h *apiHandler) addTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		Direction string `json:"direction"`
		Listen    string `json:"listen"`
		Remote    string `json:"remote"`
		Protocol  string `json:"protocol"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	// Accept CLI/WebUI ("local"/"remote"/"reverse"/"relay") and legacy API ("inbound"/"outbound") directions.
	switch req.Direction {
	case "local", "outbound":
		req.Direction = "local"
	case "remote", "inbound", "reverse":
		req.Direction = "remote"
	case "relay":
		req.Direction = "relay"
	default:
		writeError(w, http.StatusBadRequest, "direction must be local, remote, relay, inbound, or outbound")
		return
	}
	if len(req.Listen) > maxTunnelAddr || len(req.Remote) > maxTunnelAddr {
		writeError(w, http.StatusBadRequest, "listen/remote address too long")
		return
	}

	proto := req.Protocol
	if proto == "" {
		proto = "tcp"
	}
	tunnel, err := h.provider.AddTunnel(id, req.Direction, req.Listen, req.Remote, proto)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, tunnel)
}

// addReverseTunnel creates a reverse tunnel (direction="remote") as a convenience endpoint.
// POST /api/sessions/{id}/tunnels/reverse
func (h *apiHandler) addReverseTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		Listen   string `json:"listen"`
		Remote   string `json:"remote"`
		Protocol string `json:"protocol"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Listen) > maxTunnelAddr || len(req.Remote) > maxTunnelAddr {
		writeError(w, http.StatusBadRequest, "listen/remote address too long")
		return
	}
	proto := req.Protocol
	if proto == "" {
		proto = "tcp"
	}
	tunnel, err := h.provider.AddReverseTunnel(id, req.Listen, req.Remote, proto)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, tunnel)
}

func (h *apiHandler) removeTunnel(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	tunnelID := r.PathValue("tid")

	if err := h.provider.RemoveTunnel(sessionID, tunnelID); err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeError(w, http.StatusNotFound, err.Error())
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *apiHandler) getRoutes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	routes := h.provider.GetRoutes(id)
	if routes == nil {
		routes = []RouteInfo{}
	}
	writeJSON(w, http.StatusOK, routes)
}

func (h *apiHandler) addRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	// Validate route CIDR strictly to prevent ip-route argument injection.
	if req.CIDR == "" {
		writeError(w, http.StatusBadRequest, "cidr is required")
		return
	}
	if len(req.CIDR) > maxRouteCIDR {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("cidr too long (max %d bytes)", maxRouteCIDR))
		return
	}
	if _, _, err := net.ParseCIDR(req.CIDR); err != nil {
		writeError(w, http.StatusBadRequest, "invalid CIDR notation")
		return
	}

	route, err := h.provider.AddRoute(id, req.CIDR)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, route)
}

func (h *apiHandler) removeRoute(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	cidr := r.PathValue("cidr")

	if err := h.provider.RemoveRoute(sessionID, cidr); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *apiHandler) startTun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.StartTun(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ifaceName, magicIP := h.provider.GetTunInfo(id)
	writeJSON(w, http.StatusOK, map[string]string{
		"status":    "active",
		"interface": ifaceName,
		"magic_ip":  magicIP,
	})
}

func (h *apiHandler) stopTun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.StopTun(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (h *apiHandler) stopTunnel(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	tunnelID := r.PathValue("tid")

	if err := h.provider.StopTunnel(sessionID, tunnelID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped", "id": tunnelID})
}

func (h *apiHandler) startTunnel(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	tunnelID := r.PathValue("tid")

	if err := h.provider.StartTunnel(sessionID, tunnelID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "started", "id": tunnelID})
}

func (h *apiHandler) killSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.KillSession(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *apiHandler) killAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.KillAgent(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "agent killed"})
}

func (h *apiHandler) startSOCKS5(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		Listen   string `json:"listen"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Listen == "" {
		req.Listen = "127.0.0.1:1080"
	}

	if err := h.provider.StartSOCKS5WithAuth(id, req.Listen, req.Username, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "active",
		"listen": req.Listen,
	})
}

// startSOCKS5Chained starts a SOCKS5 proxy that chains through multiple sessions.
// POST /api/sessions/socks5-chain
func (h *apiHandler) startSOCKS5Chained(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	type chainReq struct {
		SessionIDs []string `json:"session_ids"`
		Listen     string   `json:"listen"`
	}
	var req chainReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.SessionIDs) < 2 {
		writeError(w, http.StatusBadRequest, "at least 2 session IDs required for chaining")
		return
	}
	if req.Listen == "" {
		req.Listen = "127.0.0.1:1080"
	}
	if err := h.provider.StartSOCKS5Chained(req.SessionIDs, req.Listen); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":      "active",
		"listen":      req.Listen,
		"session_ids": req.SessionIDs,
	})
}

func (h *apiHandler) stopSOCKS5(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.StopSOCKS5(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (h *apiHandler) startReverseSOCKS5(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		Listen   string `json:"listen"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Listen == "" {
		req.Listen = "127.0.0.1:1080"
	}
	if err := proxy.ValidateSOCKS5ListenAuth(req.Listen, req.Username, req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.provider.SendSOCKS5StartWithAuth(id, req.Listen, req.Username, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "requested",
		"listen": req.Listen,
	})
}

func (h *apiHandler) stopReverseSOCKS5(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.SendSOCKS5Stop(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (h *apiHandler) execCommand(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		Command string `json:"command"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Command == "" {
		writeError(w, http.StatusBadRequest, "command is required")
		return
	}
	if len(req.Command) > maxCommandLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("command too long (max %d bytes)", maxCommandLen))
		return
	}

	output, err := h.provider.ExecCommand(id, req.Command)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"output": output, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"output": output})
}

func (h *apiHandler) downloadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		FilePath string `json:"file_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.FilePath == "" {
		writeError(w, http.StatusBadRequest, "file_path is required")
		return
	}
	if len(req.FilePath) > maxFilePathLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("file path too long (max %d bytes)", maxFilePathLen))
		return
	}

	resp, err := h.provider.DownloadFile(id, req.FilePath)
	if resp != nil && resp.Error != "" {
		writeJSON(w, http.StatusOK, map[string]string{"error": resp.Error})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *apiHandler) uploadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		FilePath string `json:"file_path"`
		Data     []byte `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.FilePath == "" {
		writeError(w, http.StatusBadRequest, "file_path is required")
		return
	}
	if len(req.Data) == 0 {
		writeError(w, http.StatusBadRequest, "data is required")
		return
	}

	resp, err := h.provider.UploadFile(id, req.FilePath, req.Data)
	if resp != nil && resp.Error != "" {
		writeJSON(w, http.StatusOK, map[string]string{"error": resp.Error})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// uploadFileChunked handles chunked file uploads for large files.
// POST /api/sessions/{id}/upload-chunked
func (h *apiHandler) uploadFileChunked(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req struct {
		FilePath string `json:"file_path"`
		Data     []byte `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.FilePath == "" {
		writeError(w, http.StatusBadRequest, "file_path is required")
		return
	}
	if len(req.Data) == 0 {
		writeError(w, http.StatusBadRequest, "data is required")
		return
	}

	resp, err := h.provider.UploadFileChunked(id, req.FilePath, req.Data)
	if resp != nil && resp.Error != "" {
		writeJSON(w, http.StatusOK, map[string]string{"error": resp.Error})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- v4.0 API handlers ---

func (h *apiHandler) sleepAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Seconds int64 `json:"seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Seconds <= 0 {
		writeError(w, http.StatusBadRequest, "seconds must be positive")
		return
	}
	if err := h.provider.SleepAgent(id, time.Duration(req.Seconds)*time.Second); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sleep sent"})
}

func (h *apiHandler) topology(w http.ResponseWriter, _ *http.Request) {
	topo := h.provider.BuildTopology()
	writeJSON(w, http.StatusOK, map[string]string{"topology": topo})
}

func (h *apiHandler) startTap(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		CIDR       string                      `json:"cidr"`
		AgentIface string                      `json:"agent_iface,omitempty"`
		RelayPorts []protocol.RelayPortMapping `json:"relay_ports,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := h.provider.StartTap(id, req.CIDR, req.AgentIface, req.RelayPorts); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "tap started"})
}

func (h *apiHandler) stopTap(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.provider.StopTap(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "tap stopped"})
}

func (h *apiHandler) scanSubnet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		CIDR  string          `json:"cidr"`
		Ports json.RawMessage `json:"ports"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.CIDR == "" {
		writeError(w, http.StatusBadRequest, "cidr is required")
		return
	}
	var portsStr string
	if len(req.Ports) > 0 && string(req.Ports) != "null" {
		if err := json.Unmarshal(req.Ports, &portsStr); err != nil {
			var portNums []int
			if err2 := json.Unmarshal(req.Ports, &portNums); err2 != nil {
				writeError(w, http.StatusBadRequest, "invalid ports: expected comma-separated string or array of integers")
				return
			}
			parts := make([]string, 0, len(portNums))
			for _, p := range portNums {
				if p > 0 && p <= 65535 {
					parts = append(parts, fmt.Sprintf("%d", p))
				}
			}
			if len(portNums) > 0 && len(parts) == 0 {
				writeError(w, http.StatusBadRequest, "invalid ports: no values in 1-65535 range")
				return
			}
			portsStr = strings.Join(parts, ",")
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	targets, err := h.provider.ScanSubnet(ctx, id, req.CIDR, portsStr, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, targets)
}

func (h *apiHandler) getScanResults(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	results := h.provider.GetScanResults(id)
	if results == nil {
		results = []*discovery.Target{}
	}
	writeJSON(w, http.StatusOK, results)
}

func (h *apiHandler) setLabel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	h.provider.SetLabel(id, req.Label)
	writeJSON(w, http.StatusOK, map[string]string{"status": "label set"})
}

func (h *apiHandler) setHostNote(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	var req struct {
		Note string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	h.provider.SetHostNote(ip, req.Note)
	writeJSON(w, http.StatusOK, map[string]string{"status": "note set"})
}

func (h *apiHandler) getHostNote(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	note := h.provider.GetHostNote(ip)
	writeJSON(w, http.StatusOK, map[string]string{"ip": ip, "note": note})
}

func (h *apiHandler) getLabel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	label := h.provider.GetLabel(id)
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "label": label})
}

func (h *apiHandler) clearScanResults(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h.provider.ClearScanResults(id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (h *apiHandler) suggestRoutes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	routes := h.provider.SuggestRoutes(id)
	if routes == nil {
		routes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"routes": routes})
}

func (h *apiHandler) getAllHostNotes(w http.ResponseWriter, _ *http.Request) {
	notes := h.provider.GetAllHostNotes()
	if notes == nil {
		notes = map[string]string{}
	}
	writeJSON(w, http.StatusOK, notes)
}

func (h *apiHandler) upgradeAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Binary []byte   `json:"binary"`
		Args   []string `json:"args"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Binary) == 0 {
		writeError(w, http.StatusBadRequest, "binary is required")
		return
	}
	if err := h.provider.UpgradeAgent(id, req.Binary, req.Args); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "upgrade sent"})
}

func (h *apiHandler) listTunnelClients(w http.ResponseWriter, r *http.Request) {
	if h.tunnelClients == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	entries := h.tunnelClients.List()
	writeJSON(w, http.StatusOK, entries)
}

func (h *apiHandler) startTunnelClient(w http.ResponseWriter, r *http.Request) {
	if h.tunnelClients == nil {
		writeError(w, http.StatusServiceUnavailable, "tunnel client manager not available")
		return
	}
	var req struct {
		ServerURL string            `json:"server_url"`
		Key       string            `json:"key"`
		SocksAddr string            `json:"socks_addr"`
		Secure    bool              `json:"secure"`
		Headers   map[string]string `json:"headers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.ServerURL == "" {
		writeError(w, http.StatusBadRequest, "server_url is required")
		return
	}
	if req.SocksAddr == "" {
		req.SocksAddr = "127.0.0.1:1080"
	}

	cfg := &httptunnel.ClientConfig{
		ServerURL:     req.ServerURL,
		SocksAddr:     req.SocksAddr,
		Secure:        req.Secure,
		CustomHeaders: req.Headers,
	}
	if req.Key != "" {
		cfg.Key = []byte(req.Key)
	}

	entry, err := h.tunnelClients.Add(cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, entry)
}

func (h *apiHandler) stopTunnelClient(w http.ResponseWriter, r *http.Request) {
	if h.tunnelClients == nil {
		writeError(w, http.StatusServiceUnavailable, "tunnel client manager not available")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing tunnel client id")
		return
	}
	if err := h.tunnelClients.Remove(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

// ── Listener endpoints ────────────────────────────────────────────────────────

func (h *apiHandler) listListeners(w http.ResponseWriter, _ *http.Request) {
	if h.listenerMgr == nil {
		writeJSON(w, http.StatusOK, []ListenerInfo{})
		return
	}
	writeJSON(w, http.StatusOK, h.listenerMgr.ListListeners())
}

func (h *apiHandler) addListener(w http.ResponseWriter, r *http.Request) {
	if h.listenerMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "listener manager not available")
		return
	}
	var req struct {
		Transport string `json:"transport"`
		Addr      string `json:"addr"`
		TLS       bool   `json:"tls"`
		MTLS      bool   `json:"mtls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Transport == "" {
		writeError(w, http.StatusBadRequest, "transport is required")
		return
	}
	if req.Addr == "" {
		writeError(w, http.StatusBadRequest, "addr is required")
		return
	}
	info, err := h.listenerMgr.AddListener(req.Transport, req.Addr, req.TLS, req.MTLS)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (h *apiHandler) genPayload(w http.ResponseWriter, r *http.Request) {
	if h.payloadGen == nil {
		writeError(w, http.StatusServiceUnavailable, "payload generator not available")
		return
	}
	var cfg PayloadGenConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if cfg.Server == "" {
		writeError(w, http.StatusBadRequest, "server is required")
		return
	}

	filename, data, err := h.payloadGen.GenerateAgent(cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Lazily activate mTLS and register the active token verifier only after
	// payload generation succeeds so a failed build never mutates live
	// admission and any token generated by GenerateAgent is admitted before
	// the payload binary is returned.
	caPath := filepath.Join(h.certDir, "ca.pem")
	caKeyPath := filepath.Join(h.certDir, "ca-key.pem")
	ca, caErr := certgen.LoadOrGenerateCA(caPath, caKeyPath, 10*365*24*time.Hour)
	if caErr != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("load CA: %v", caErr))
		return
	}
	tokenPath := filepath.Join(h.certDir, "auth-token.bin")
	records, tokenErr := auth.LoadOrGenerateTokenRecords(tokenPath)
	if tokenErr != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("load token: %v", tokenErr))
		return
	}
	challengeVerifier, cvErr := auth.NewExpiringMultiChallengeVerifier(records)
	if cvErr != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("create verifier: %v", cvErr))
		return
	}
	if h.listenerMgr != nil {
		h.listenerMgr.EnableMTLS(ca, challengeVerifier, tokenPath)

		// Refresh existing listeners to pick up the new mTLS config.
		// This replaces plain-TLS listeners with mTLS-enabled ones.
		if refreshErr := h.listenerMgr.RefreshListeners(); refreshErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Refresh listeners after mTLS activation: %v\n", refreshErr)
			// Non-fatal: new listeners added via API will use mTLS; existing ones
			// will continue with plain TLS until manually recycled.
		}
	}
	safeFilename := strings.NewReplacer("\"", "", "\r", "", "\n", "", "/", "", "\\", "").Replace(filepath.Base(filename))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeFilename))
	w.WriteHeader(http.StatusOK)
	if _, wErr := w.Write(data); wErr != nil {
		fmt.Fprintf(os.Stderr, "[!] Payload generation write failed: %v\n", wErr)
	}
}

func (h *apiHandler) removeListener(w http.ResponseWriter, r *http.Request) {
	if h.listenerMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "listener manager not available")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing listener id")
		return
	}
	if err := h.listenerMgr.RemoveListener(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// rotateToken handles POST /api/auth/rotate — rotates the auth token with a 24h grace period.
func (h *apiHandler) rotateToken(w http.ResponseWriter, r *http.Request) {
	me := operatorFromRequest(r)
	if !me.Role.IsAdmin() {
		writeError(w, http.StatusForbidden, "admin role required to rotate auth token")
		return
	}
	if h.listenerMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "listener manager not available")
		return
	}

	var body struct {
		GracePeriod string `json:"grace_period"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	grace := 24 * time.Hour
	if body.GracePeriod != "" {
		g, err := time.ParseDuration(body.GracePeriod)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid grace_period duration")
			return
		}
		grace = g
	}

	if err := h.listenerMgr.RotateToken(grace); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := map[string]interface{}{
		"status":       "rotated",
		"grace_period": grace.String(),
	}
	if h.certDir != "" {
		tokenPath := filepath.Join(h.certDir, "auth-token.bin")
		if records, err := auth.LoadTokenRecords(tokenPath); err == nil {
			if len(records) >= 2 {
				prevExp := records[0].ExpiresAt
				resp["previous_token_retained"] = true
				if !prevExp.IsZero() {
					resp["previous_expires_at"] = prevExp.UTC().Format(time.RFC3339)
					remaining := time.Until(prevExp).Truncate(time.Second)
					if remaining < 0 {
						remaining = 0
					}
					if remaining < grace {
						resp["grace_period"] = remaining.String()
					}
				}
			} else {
				resp["previous_token_retained"] = false
				resp["grace_period"] = "0s"
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// Issue 6: Input validation constants
const (
	maxCommandLen  = 8192 // 8KB max command
	maxFilePathLen = 4096 // 4KB max file path
	maxTunnelAddr  = 512  // max address length
	maxRouteCIDR   = 64   // max CIDR string
)

// ── Multi-operator RBAC, session lock, shared loot & audit handlers ──────────

type operatorPublicInfo struct {
	Name    string        `json:"name"`
	Role    operator.Role `json:"role"`
	Created time.Time     `json:"created"`
}

func (h *apiHandler) listOperators(w http.ResponseWriter, r *http.Request) {
	me := operatorFromRequest(r)
	rawOps := h.operators.ListOperators()
	ops := make([]operatorPublicInfo, 0, len(rawOps))
	for _, o := range rawOps {
		ops = append(ops, operatorPublicInfo{Name: o.Name, Role: o.Role, Created: o.Created})
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Name < ops[j].Name })
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"me":        map[string]interface{}{"name": me.Name, "role": me.Role},
		"operators": ops,
	})
}

func (h *apiHandler) addOperator(w http.ResponseWriter, r *http.Request) {
	me := operatorFromRequest(r)
	if !me.Role.IsAdmin() {
		writeError(w, http.StatusForbidden, "admin role required to manage operators")
		return
	}
	var req struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	role := operator.Role(strings.ToLower(strings.TrimSpace(req.Role)))
	if role == "" {
		role = operator.RoleOperator
	}
	tok, err := h.operators.AddOperator(req.Name, role)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"name":  strings.TrimSpace(req.Name),
		"role":  role,
		"token": tok,
	})
}

func (h *apiHandler) removeOperator(w http.ResponseWriter, r *http.Request) {
	me := operatorFromRequest(r)
	if !me.Role.IsAdmin() {
		writeError(w, http.StatusForbidden, "admin role required to manage operators")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "operator name required")
		return
	}
	h.operators.RemoveOperator(name)
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed", "name": name})
}

func (h *apiHandler) getSessionLock(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("id")
	holder := h.operators.SessionLockedBy(sid)
	writeJSON(w, http.StatusOK, map[string]string{"session_id": sid, "locked_by": holder})
}

func (h *apiHandler) lockSession(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("id")
	me := operatorFromRequest(r)
	if err := h.operators.LockSession(sid, me.Name); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"session_id": sid, "locked_by": me.Name})
}

func (h *apiHandler) unlockSession(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("id")
	me := operatorFromRequest(r)
	if me.Role.IsAdmin() {
		h.operators.ForceUnlockSession(sid)
		writeJSON(w, http.StatusOK, map[string]string{"session_id": sid, "locked_by": ""})
		return
	}
	if err := h.operators.UnlockSession(sid, me.Name); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"session_id": sid, "locked_by": ""})
}

func (h *apiHandler) listLoot(w http.ResponseWriter, _ *http.Request) {
	entries := h.operators.ListLoot()
	if entries == nil {
		entries = []operator.LootEntry{}
	}
	writeJSON(w, http.StatusOK, entries)
}

func (h *apiHandler) addLoot(w http.ResponseWriter, r *http.Request) {
	me := operatorFromRequest(r)
	var req struct {
		Type string `json:"type"`
		Host string `json:"host"`
		Data string `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Data = strings.TrimSpace(req.Data)
	if req.Data == "" {
		writeError(w, http.StatusBadRequest, "data is required")
		return
	}
	if req.Type == "" {
		req.Type = "finding"
	}
	id := h.operators.AddLoot(req.Type, strings.TrimSpace(req.Host), req.Data, me.Name)
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "added_by": me.Name})
}

func (h *apiHandler) listAudit(w http.ResponseWriter, _ *http.Request) {
	entries := h.operators.AuditLog()
	if entries == nil {
		entries = []operator.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, entries)
}
