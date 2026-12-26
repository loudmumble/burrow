package web

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/discovery"
	"github.com/loudmumble/burrow/internal/operator"
	"github.com/loudmumble/burrow/internal/protocol"
	"golang.org/x/time/rate"
)

// mockProvider implements SessionProvider with canned data.
type mockProvider struct {
	sessions         []SessionInfo
	tunnels          map[string][]TunnelInfo
	routes           map[string][]RouteInfo
	lastScanPorts    string
	downloadAgentErr string
	uploadAgentErr   string
	rsocksStarts     int
	rsocksListen     string
	rsocksUsername   string
	rsocksPassword   string
}

func newMockProvider() *mockProvider {
	return &mockProvider{
		sessions: []SessionInfo{
			{
				ID:        "abc",
				Hostname:  "target-1",
				OS:        "linux",
				IPs:       []string{"10.0.0.5", "192.168.1.10"},
				Active:    true,
				CreatedAt: "2025-01-01T00:00:00Z",
				Tunnels:   1,
				Routes:    1,
				BytesIn:   1024,
				BytesOut:  2048,
			},
			{
				ID:        "def",
				Hostname:  "target-2",
				OS:        "windows",
				IPs:       []string{"10.0.0.6"},
				Active:    false,
				CreatedAt: "2025-01-02T00:00:00Z",
			},
		},
		tunnels: map[string][]TunnelInfo{
			"abc": {
				{
					ID:         "t1",
					SessionID:  "abc",
					Direction:  "local",
					ListenAddr: "127.0.0.1:8080",
					RemoteAddr: "10.0.0.5:80",
					Protocol:   "tcp",
					Active:     true,
				},
			},
		},
		routes: map[string][]RouteInfo{
			"abc": {
				{CIDR: "10.0.0.0/24", SessionID: "abc", Active: true},
			},
		},
	}
}

func (m *mockProvider) ListSessions() []SessionInfo { return m.sessions }

func (m *mockProvider) GetSession(id string) (SessionInfo, bool) {
	for _, s := range m.sessions {
		if s.ID == id {
			return s, true
		}
	}
	return SessionInfo{}, false
}

func (m *mockProvider) GetTunnels(sessionID string) []TunnelInfo {
	return m.tunnels[sessionID]
}

func (m *mockProvider) GetRoutes(sessionID string) []RouteInfo {
	return m.routes[sessionID]
}

func (m *mockProvider) AddTunnel(sessionID, direction, listen, remote, proto string) (TunnelInfo, error) {
	t := TunnelInfo{
		ID:         fmt.Sprintf("t%d", len(m.tunnels[sessionID])+1),
		SessionID:  sessionID,
		Direction:  direction,
		ListenAddr: listen,
		RemoteAddr: remote,
		Protocol:   proto,
		Active:     true,
	}
	m.tunnels[sessionID] = append(m.tunnels[sessionID], t)
	return t, nil
}
func (m *mockProvider) AddReverseTunnel(sessionID, listen, remote, proto string) (TunnelInfo, error) {
	return m.AddTunnel(sessionID, "remote", listen, remote, proto)
}

func (m *mockProvider) RemoveTunnel(sessionID, tunnelID string) error {
	tunnels := m.tunnels[sessionID]
	for i, t := range tunnels {
		if t.ID == tunnelID {
			m.tunnels[sessionID] = append(tunnels[:i], tunnels[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("tunnel %s not found", tunnelID)
}

func (m *mockProvider) StopTunnel(sessionID, tunnelID string) error {
	tunnels := m.tunnels[sessionID]
	for _, t := range tunnels {
		if t.ID == tunnelID {
			t.Active = false
			return nil
		}
	}
	return fmt.Errorf("tunnel %s not found", tunnelID)
}

func (m *mockProvider) StartTunnel(sessionID, tunnelID string) error {
	tunnels := m.tunnels[sessionID]
	for _, t := range tunnels {
		if t.ID == tunnelID {
			t.Active = true
			return nil
		}
	}
	return fmt.Errorf("tunnel %s not found", tunnelID)
}

func (m *mockProvider) AddRoute(sessionID, cidr string) (RouteInfo, error) {
	r := RouteInfo{CIDR: cidr, SessionID: sessionID, Active: true}
	m.routes[sessionID] = append(m.routes[sessionID], r)
	return r, nil
}

func (m *mockProvider) RemoveRoute(sessionID, cidr string) error {
	routes := m.routes[sessionID]
	for i, r := range routes {
		if r.CIDR == cidr {
			m.routes[sessionID] = append(routes[:i], routes[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("route %s not found", cidr)
}

func (m *mockProvider) StartTun(sessionID string) error          { return nil }
func (m *mockProvider) StopTun(sessionID string) error           { return nil }
func (m *mockProvider) IsTunActive(sessionID string) bool        { return false }
func (m *mockProvider) GetTunInfo(sessionID string) (string, string) { return "", "" }
func (m *mockProvider) StartTap(sessionID, tapCIDR, agentIface string, relayPorts []protocol.RelayPortMapping) error {
	return nil
}
func (m *mockProvider) StopTap(sessionID string) error           { return nil }
func (m *mockProvider) IsTapActive(sessionID string) bool        { return false }
func (m *mockProvider) IsSOCKS5Active(sessionID string) bool                                  { return false }
func (m *mockProvider) SOCKS5Addr(sessionID string) string                                    { return "127.0.0.1:1080" }
func (m *mockProvider) StartSOCKS5(sessionID, listenAddr string) error                        { return nil }
func (m *mockProvider) StartSOCKS5WithAuth(sessionID, listenAddr, username, password string) error { return nil }
func (m *mockProvider) StartSOCKS5Chained(sessionIDs []string, listenAddr string) error           { return nil }
func (m *mockProvider) StopSOCKS5(sessionID string) error                                     { return nil }
func (m *mockProvider) IsReverseSOCKS5Active(sessionID string) bool                           { return false }
func (m *mockProvider) ReverseSOCKS5Addr(sessionID string) string                             { return "" }
func (m *mockProvider) SendSOCKS5Start(sessionID, listenAddr string) error {
	return m.SendSOCKS5StartWithAuth(sessionID, listenAddr, "", "")
}
func (m *mockProvider) SendSOCKS5StartWithAuth(sessionID, listenAddr, username, password string) error {
	m.rsocksStarts++
	m.rsocksListen = listenAddr
	m.rsocksUsername = username
	m.rsocksPassword = password
	return nil
}
func (m *mockProvider) SendSOCKS5Stop(sessionID string) error                                 { return nil }
func (m *mockProvider) KillAgent(sessionID string) error              { return nil }
func (m *mockProvider) KillSession(sessionID string) error             { return nil }
func (m *mockProvider) ExecCommand(sessionID, command string) (string, error) {
	return "mock exec output", nil
}
func (m *mockProvider) DownloadFile(sessionID, filePath string) (*protocol.FileDownloadResponsePayload, error) {
	if m.downloadAgentErr != "" {
		return &protocol.FileDownloadResponsePayload{
			ID:    "dl1",
			Error: m.downloadAgentErr,
		}, fmt.Errorf("agent error: %s", m.downloadAgentErr)
	}
	return &protocol.FileDownloadResponsePayload{
		ID:       "dl1",
		FileName: "test.txt",
		Data:     []byte("mock file data"),
		Size:     14,
	}, nil
}
func (m *mockProvider) UploadFile(sessionID, filePath string, data []byte) (*protocol.FileUploadResponsePayload, error) {
	if m.uploadAgentErr != "" {
		return &protocol.FileUploadResponsePayload{
			ID:    "ul1",
			Error: m.uploadAgentErr,
		}, fmt.Errorf("agent error: %s", m.uploadAgentErr)
	}
	return &protocol.FileUploadResponsePayload{
		ID:   "ul1",
		Size: int64(len(data)),
	}, nil
}
func (m *mockProvider) UploadFileChunked(sessionID, filePath string, data []byte) (*protocol.FileUploadCompletePayload, error) {
	if m.uploadAgentErr != "" {
		return &protocol.FileUploadCompletePayload{
			ID:    "ul1",
			Error: m.uploadAgentErr,
		}, fmt.Errorf("agent error: %s", m.uploadAgentErr)
	}
	return &protocol.FileUploadCompletePayload{
		ID:   "ul1",
		Size: int64(len(data)),
	}, nil
}

func (m *mockProvider) SleepAgent(sessionID string, d time.Duration) error { return nil }
func (m *mockProvider) UpgradeAgent(sessionID string, binary []byte, args []string) error { return nil }
func (m *mockProvider) BuildTopology() string { return "[Server]\n  └── (mock)\n" }
func (m *mockProvider) SetLabel(sessionID, label string) {}
func (m *mockProvider) GetLabel(sessionID string) string { return "" }
func (m *mockProvider) ScanSubnet(_ context.Context, sessionID, cidr, ports string, _ func(*discovery.Target)) ([]*discovery.Target, error) {
	m.lastScanPorts = ports
	return nil, nil
}
func (m *mockProvider) GetScanResults(sessionID string) []*discovery.Target { return nil }
func (m *mockProvider) ClearScanResults(sessionID string)                   {}
func (m *mockProvider) SuggestRoutes(sessionID string) []string             { return nil }
func (m *mockProvider) GetAllHostNotes() map[string]string                  { return nil }
func (m *mockProvider) SetHostNote(ip, note string) {}
func (m *mockProvider) GetHostNote(ip string) string { return "" }

type authTransport struct {
	http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer test-token")
	if t.RoundTripper == nil {
		return http.DefaultTransport.RoundTrip(req)
	}
	return t.RoundTripper.RoundTrip(req)
}

// newTestServer creates an httptest.Server with full API wired up.
func newTestServer(provider SessionProvider, events *EventBus) *httptest.Server {
	mux := http.NewServeMux()
	registerAPIRoutes(mux, provider, nil, nil, "test-token", nil, "")

	h := &apiHandler{apiToken: "test-token", rateLimiterAPI: rate.NewLimiter(rate.Limit(100), 200)}
	mux.Handle("GET /api/events", h.authenticatedRateLimit(h.rateLimiterAPI, events))

	// static files
	staticHandler := http.FileServer(http.FS(StaticFS))
	mux.Handle("/static/", staticHandler)

	ts := httptest.NewServer(mux)

	// Set the default client to always inject the authorization header
	http.DefaultClient.Transport = &authTransport{http.DefaultTransport}

	return ts
}

func TestListSessions(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/sessions")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected JSON content type, got %s", ct)
	}

	var sessions []SessionInfo
	if err := json.NewDecoder(resp.Body).Decode(&sessions); err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}
	if sessions[0].ID != "abc" {
		t.Errorf("expected first session ID 'abc', got %q", sessions[0].ID)
	}
}

func TestGetSession(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// Found
	resp, err := http.Get(ts.URL + "/api/sessions/abc")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var sess SessionInfo
	json.NewDecoder(resp.Body).Decode(&sess)
	if sess.Hostname != "target-1" {
		t.Errorf("expected hostname 'target-1', got %q", sess.Hostname)
	}

	// Not found
	resp2, err := http.Get(ts.URL + "/api/sessions/unknown")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp2.StatusCode)
	}
}

func TestGetTunnels(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/sessions/abc/tunnels")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var tunnels []TunnelInfo
	json.NewDecoder(resp.Body).Decode(&tunnels)
	if len(tunnels) != 1 {
		t.Fatalf("expected 1 tunnel, got %d", len(tunnels))
	}
	if tunnels[0].ID != "t1" {
		t.Errorf("expected tunnel ID 't1', got %q", tunnels[0].ID)
	}
}

func TestAddTunnel(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"direction":"remote","listen":"0.0.0.0:9090","remote":"10.0.0.5:8080","protocol":"tcp"}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/tunnels", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var tunnel TunnelInfo
	json.NewDecoder(resp.Body).Decode(&tunnel)
	if tunnel.Direction != "remote" {
		t.Errorf("expected direction 'remote', got %q", tunnel.Direction)
	}
	if tunnel.ListenAddr != "0.0.0.0:9090" {
		t.Errorf("expected listen '0.0.0.0:9090', got %q", tunnel.ListenAddr)
	}
}

func TestRemoveTunnel(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/sessions/abc/tunnels/t1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", resp.StatusCode)
	}

	// Verify removed
	if len(mp.tunnels["abc"]) != 0 {
		t.Errorf("expected 0 tunnels, got %d", len(mp.tunnels["abc"]))
	}

	// Remove non-existent
	req2, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/sessions/abc/tunnels/nonexistent", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp2.StatusCode)
	}
}

func TestGetRoutes(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/sessions/abc/routes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var routes []RouteInfo
	json.NewDecoder(resp.Body).Decode(&routes)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
}

func TestAddRoute(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"cidr":"172.16.0.0/16"}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/routes", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var route RouteInfo
	json.NewDecoder(resp.Body).Decode(&route)
	if route.CIDR != "172.16.0.0/16" {
		t.Errorf("expected CIDR '172.16.0.0/16', got %q", route.CIDR)
	}
}

func TestRemoveRoute(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// URL-encode the slash in CIDR
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/sessions/abc/routes/10.0.0.0%2F24", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", resp.StatusCode)
	}
	if len(mp.routes["abc"]) != 0 {
		t.Errorf("expected 0 routes after remove, got %d", len(mp.routes["abc"]))
	}
}

func TestEventBus(t *testing.T) {
	eb := NewEventBus()

	ch := eb.Subscribe()
	defer eb.Unsubscribe(ch)

	evt := Event{Type: EventSessionConnect, Data: map[string]string{"id": "abc"}}
	eb.Publish(evt)

	select {
	case received := <-ch:
		if received.Type != EventSessionConnect {
			t.Errorf("expected event type %s, got %s", EventSessionConnect, received.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestEventBusDropsWhenFull(t *testing.T) {
	eb := NewEventBus()
	ch := eb.Subscribe()
	defer eb.Unsubscribe(ch)

	// Fill the buffer
	for i := 0; i < subscriberBufSize+10; i++ {
		eb.Publish(Event{Type: EventStats, Data: i})
	}

	// Should have exactly subscriberBufSize events
	count := len(ch)
	if count != subscriberBufSize {
		t.Errorf("expected %d buffered events, got %d", subscriberBufSize, count)
	}
}

func TestSSEHandler(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %s", ct)
	}

	// Publish an event after connection
	go func() {
		time.Sleep(100 * time.Millisecond)
		eb.Publish(Event{Type: EventSessionConnect, Data: map[string]string{"id": "xyz"}})
	}()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			payload := strings.TrimPrefix(line, "data: ")
			var evt Event
			if err := json.Unmarshal([]byte(payload), &evt); err != nil {
				t.Fatalf("failed to parse SSE data: %v", err)
			}
			if evt.Type != EventSessionConnect {
				t.Errorf("expected %s, got %s", EventSessionConnect, evt.Type)
			}
			return // success
		}
	}
	if ctx.Err() != nil {
		t.Fatal("timed out waiting for SSE event")
	}
}

func TestStaticFiles(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// index.html
	resp, err := http.Get(ts.URL + "/static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for index.html, got %d", resp.StatusCode)
	}

	// app.js
	resp2, err := http.Get(ts.URL + "/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for app.js, got %d", resp2.StatusCode)
	}

	// style.css
	resp3, err := http.Get(ts.URL + "/static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for style.css, got %d", resp3.StatusCode)
	}
}

func TestAuthMiddlewareNoToken(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// Create a client that does NOT inject the auth header.
	noAuthClient := &http.Client{}

	resp, err := noAuthClient.Get(ts.URL + "/api/sessions")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with no token, got %d", resp.StatusCode)
	}

	var body map[string]string
	json.NewDecoder(resp.Body).Decode(&body)
	if body["error"] == "" {
		t.Error("expected error message in response body")
	}
}

func TestAuthMiddlewareWrongToken(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	noAuthClient := &http.Client{}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/sessions", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")

	resp, err := noAuthClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}
}

func TestAuthenticatedRateLimitReservesCapacity(t *testing.T) {
	h := &apiHandler{apiToken: "test-token", operators: operator.NewRegistry()}
	limiter := rate.NewLimiter(rate.Every(time.Hour), 1)
	called := 0
	handler := h.authenticatedRateLimit(limiter, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	}))

	unauthenticated := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/api/sessions", nil),
		httptest.NewRequest(http.MethodGet, "/api/sessions?token=test-token", nil),
		httptest.NewRequest(http.MethodGet, "/api/sessions", nil),
	}
	unauthenticated[2].Header.Set("Authorization", "Bearer wrong-token")
	for i, req := range unauthenticated {
		rr := httptest.NewRecorder()
		handler(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated request %d status = %d, want 401", i, rr.Code)
		}
	}

	authorized := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	authorized.Header.Set("Authorization", "Bearer test-token")
	rr := httptest.NewRecorder()
	handler(rr, authorized)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("first authorized request status = %d, want 204", rr.Code)
	}
	if called != 1 {
		t.Fatalf("handler calls = %d, want 1", called)
	}

	authorized = httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	authorized.Header.Set("Authorization", "Bearer test-token")
	rr = httptest.NewRecorder()
	handler(rr, authorized)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("second authorized request status = %d, want 429", rr.Code)
	}
	if called != 1 {
		t.Fatalf("rate-limited request reached handler; calls = %d", called)
	}
}

func TestAuthMiddlewareQueryParam(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// Query param token MUST be rejected on non-SSE API routes.
	noAuthClient := &http.Client{}
	resp, err := noAuthClient.Get(ts.URL + "/api/sessions?token=test-token")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with query param token on /api/sessions, got %d", resp.StatusCode)
	}

	// Query param token MUST work on /api/events (SSE).
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/events?token=test-token", nil)
	sseResp, err := noAuthClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with query param token on /api/events, got %d", sseResp.StatusCode)
	}

	// Empty apiToken MUST fail closed with 401.
	h := &apiHandler{apiToken: ""}
	rr := httptest.NewRecorder()
	h.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))(rr, httptest.NewRequest("GET", "/api/sessions", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when apiToken is empty, got %d", rr.Code)
	}
}

func TestExecEndpoint(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"command":"whoami"}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/exec", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	if result["output"] != "mock exec output" {
		t.Errorf("expected 'mock exec output', got %q", result["output"])
	}
}

func TestExecEndpointEmptyCommand(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"command":""}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/exec", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty command, got %d", resp.StatusCode)
	}
}

func TestDownloadEndpoint(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"file_path":"/etc/passwd"}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/download", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	if result["file_name"] != "test.txt" {
		t.Errorf("expected file_name 'test.txt', got %v", result["file_name"])
	}
}

func TestDownloadEndpointEmptyPath(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"file_path":""}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/download", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty file_path, got %d", resp.StatusCode)
	}
}

func TestUploadEndpoint(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"file_path":"/tmp/test.txt","data":"aGVsbG8="}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/upload", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestUploadEndpointMissingData(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	body := `{"file_path":"/tmp/test.txt","data":""}`
	resp, err := http.Post(ts.URL+"/api/sessions/abc/upload", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty data, got %d", resp.StatusCode)
	}
}

func TestReverseSOCKS5ListenerSecurity(t *testing.T) {
	t.Run("defaults to loopback", func(t *testing.T) {
		mp := newMockProvider()
		ts := newTestServer(mp, NewEventBus())
		defer ts.Close()

		resp, err := http.Post(ts.URL+"/api/sessions/abc/rsocks5", "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if mp.rsocksStarts != 1 || mp.rsocksListen != "127.0.0.1:1080" {
			t.Fatalf("reverse SOCKS5 start = %d on %q, want one loopback start", mp.rsocksStarts, mp.rsocksListen)
		}
	})

	t.Run("rejects unauthenticated wildcard", func(t *testing.T) {
		mp := newMockProvider()
		ts := newTestServer(mp, NewEventBus())
		defer ts.Close()

		body := `{"listen":"0.0.0.0:1080"}`
		resp, err := http.Post(ts.URL+"/api/sessions/abc/rsocks5", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", resp.StatusCode)
		}
		if mp.rsocksStarts != 0 {
			t.Fatalf("provider received %d unsafe start requests, want none", mp.rsocksStarts)
		}
	})

	t.Run("allows authenticated wildcard", func(t *testing.T) {
		mp := newMockProvider()
		ts := newTestServer(mp, NewEventBus())
		defer ts.Close()

		body := `{"listen":"0.0.0.0:1080","username":"operator","password":"secret"}`
		resp, err := http.Post(ts.URL+"/api/sessions/abc/rsocks5", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if mp.rsocksStarts != 1 || mp.rsocksUsername != "operator" || mp.rsocksPassword != "secret" {
			t.Fatalf("authenticated reverse SOCKS5 request was not preserved: %#v", mp)
		}
	})
}

func TestStopStartTunnel(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// Stop tunnel
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/sessions/abc/tunnels/t1/stop", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for stop, got %d", resp.StatusCode)
	}

	// Start tunnel
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/sessions/abc/tunnels/t1/start", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for start, got %d", resp2.StatusCode)
	}
}

func TestTunStartStop(t *testing.T) {
	mp := newMockProvider()
	eb := NewEventBus()
	ts := newTestServer(mp, eb)
	defer ts.Close()

	// Start TUN
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/sessions/abc/tun", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for TUN start, got %d", resp.StatusCode)
	}

	// Stop TUN
	req2, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/sessions/abc/tun", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for TUN stop, got %d", resp2.StatusCode)
	}
}

func TestRBACAndSessionLocks(t *testing.T) {
	mp := newMockProvider()
	reg := operator.NewRegistry()
	op1Tok, err := reg.AddOperator("alice", operator.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	op2Tok, err := reg.AddOperator("bob", operator.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	viewerTok, err := reg.AddOperator("carol", operator.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	registerAPIRoutesWithOperators(mux, mp, nil, nil, "root-admin-token", nil, "", reg)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	doReq := func(method, path, tok, body string) *http.Response {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. Viewer can GET /api/sessions (200) but is denied POST /api/sessions/abc/tun (403).
	r := doReq("GET", "/api/sessions", viewerTok, "")
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET /api/sessions = %d, want 200", r.StatusCode)
	}
	r = doReq("POST", "/api/sessions/abc/tun", viewerTok, "")
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST /api/sessions/abc/tun = %d, want 403", r.StatusCode)
	}

	// 2. Non-admin operator cannot create operators (403); admin can (201).
	r = doReq("POST", "/api/operators", op1Tok, `{"name":"dave","role":"viewer"}`)
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("operator POST /api/operators = %d, want 403", r.StatusCode)
	}
	r = doReq("POST", "/api/operators", "root-admin-token", `{"name":"dave","role":"viewer"}`)
	r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("admin POST /api/operators = %d, want 201", r.StatusCode)
	}

	// 2b. Non-admin operator cannot rotate shared auth token (403); admin passes RBAC check.
	r = doReq("POST", "/api/auth/rotate", op1Tok, `{}`)
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("operator POST /api/auth/rotate = %d, want 403", r.StatusCode)
	}
	r = doReq("POST", "/api/auth/rotate", "root-admin-token", `{}`)
	r.Body.Close()
	if r.StatusCode == http.StatusForbidden {
		t.Fatalf("admin POST /api/auth/rotate was unexpectedly forbidden (403)")
	}

	// 3. Alice locks session "abc"; Bob gets 409 Conflict when trying to mutate it; Alice & Admin succeed.
	r = doReq("POST", "/api/sessions/abc/lock", op1Tok, "")
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("alice lock session = %d, want 200", r.StatusCode)
	}
	r = doReq("POST", "/api/sessions/abc/tun", op2Tok, "")
	r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("bob mutating alice-locked session = %d, want 409", r.StatusCode)
	}
	r = doReq("POST", "/api/sessions/abc/tun", op1Tok, "")
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("alice mutating own locked session = %d, want 200", r.StatusCode)
	}
	r = doReq("DELETE", "/api/sessions/abc/lock", op1Tok, "")
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("alice unlock = %d, want 200", r.StatusCode)
	}

	// 4. Shared loot & audit endpoints work and record operator identity.
	r = doReq("POST", "/api/loot", op2Tok, `{"type":"finding","host":"10.0.0.5","data":"port 443 open"}`)
	r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("bob POST /api/loot = %d, want 201", r.StatusCode)
	}
	r = doReq("GET", "/api/loot", viewerTok, "")
	var entries []operator.LootEntry
	_ = json.NewDecoder(r.Body).Decode(&entries)
	r.Body.Close()
	if len(entries) != 1 || entries[0].AddedBy != "bob" {
		t.Fatalf("unexpected loot entries: %+v", entries)
	}
	r = doReq("GET", "/api/audit", "root-admin-token", "")
	var audit []operator.AuditEntry
	_ = json.NewDecoder(r.Body).Decode(&audit)
	r.Body.Close()
	if len(audit) == 0 {
		t.Fatal("expected non-empty audit log")
	}
}

func TestScanSubnetPortsFormats(t *testing.T) {
	mp := newMockProvider()
	ts := newTestServer(mp, NewEventBus())
	defer ts.Close()

	cases := []struct {
		body       string
		wantStatus int
		wantPorts  string
	}{
		{`{"cidr":"10.0.0.0/24","ports":"22,80,443"}`, http.StatusOK, "22,80,443"},
		{`{"cidr":"10.0.0.0/24","ports":[22,80,443]}`, http.StatusOK, "22,80,443"},
		{`{"cidr":"10.0.0.0/24"}`, http.StatusOK, ""},
		{`{"cidr":"10.0.0.0/24","ports":[]}`, http.StatusOK, ""},
		{`{"cidr":"10.0.0.0/24","ports":[0,70000,-1]}`, http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		mp.lastScanPorts = "sentinel"
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/sessions/abc/scan", strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST scan (%s): %v", tc.body, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("POST scan (%s) status = %d, want %d", tc.body, resp.StatusCode, tc.wantStatus)
		}
		if tc.wantStatus == http.StatusOK && mp.lastScanPorts != tc.wantPorts {
			t.Fatalf("POST scan (%s) ports = %q, want %q", tc.body, mp.lastScanPorts, tc.wantPorts)
		}
	}
}

func TestGetServerInfoFingerprint(t *testing.T) {
	mp := newMockProvider()
	mux := http.NewServeMux()
	fullFP := "AB:CD:EF:01:23:45:67:89:AA:BB:CC:DD:EE:FF:00:11"
	registerAPIRoutesFull(mux, mp, nil, nil, "test-token", nil, "", nil, fullFP)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Unauthenticated request should fail (use fresh client; DefaultClient has authTransport).
	noAuthClient := &http.Client{}
	resp, err := noAuthClient.Get(ts.URL + "/api/info")
	if err != nil {
		t.Fatalf("GET /api/info unauth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/info unauth status = %d, want 401", resp.StatusCode)
	}

	// Authenticated request should return 4-byte short fingerprint.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/info", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/info: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/info status = %d, want 200", resp.StatusCode)
	}
	var got struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode /api/info: %v", err)
	}
	if got.Fingerprint != "AB:CD:EF:01" {
		t.Fatalf("fingerprint = %q, want %q", got.Fingerprint, "AB:CD:EF:01")
	}
}

func TestDownloadUploadAgentErrorPropagation(t *testing.T) {
	mp := newMockProvider()
	mp.downloadAgentErr = "permission denied: /etc/shadow"
	mp.uploadAgentErr = "read-only filesystem: /usr/bin/foo"
	ts := newTestServer(mp, NewEventBus())
	defer ts.Close()

	// Download agent error should return structured JSON with resp.Error (not opaque 500).
	resp, err := http.Post(ts.URL+"/api/sessions/abc/download", "application/json", strings.NewReader(`{"file_path":"/etc/shadow"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download agent error status = %d, want 200 with JSON error", resp.StatusCode)
	}
	var dlBody map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&dlBody); err != nil {
		t.Fatal(err)
	}
	if dlBody["error"] != mp.downloadAgentErr {
		t.Fatalf("download error = %q, want %q", dlBody["error"], mp.downloadAgentErr)
	}

	// Upload and chunked upload agent errors should return structured JSON with resp.Error.
	for _, ep := range []string{"/api/sessions/abc/upload", "/api/sessions/abc/upload-chunked"} {
		resp2, err := http.Post(ts.URL+ep, "application/json", strings.NewReader(`{"file_path":"/usr/bin/foo","data":"aGVsbG8="}`))
		if err != nil {
			t.Fatal(err)
		}
		var ulBody map[string]string
		_ = json.NewDecoder(resp2.Body).Decode(&ulBody)
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("%s agent error status = %d, want 200 with JSON error", ep, resp2.StatusCode)
		}
		if ulBody["error"] != mp.uploadAgentErr {
			t.Fatalf("%s error = %q, want %q", ep, ulBody["error"], mp.uploadAgentErr)
		}
	}
}


