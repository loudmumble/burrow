// Package marshald provides a client for registering Burrow with the Marshald
// agent marketplace, sending heartbeats, and running a pull-based task worker
// over TLS 1.3 mutual TLS.
package marshald

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/mtls-core/mtls"
)

const (
	unitName     = "burrow"
	tlsCertEnv   = "BURROW_TLS_CERT"
	tlsKeyEnv    = "BURROW_TLS_KEY"
	tlsCAEnv     = "BURROW_TLS_CA"
	publicURLEnv = "BURROW_PUBLIC_URL"
)

var errAgentNotFound = errors.New("marshald: agent not found")

type failClosedTransport struct {
	err error
}

func (t failClosedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, t.err
}

type httpStatusError struct {
	statusCode int
	msg        string
}

func (e *httpStatusError) Error() string {
	return e.msg
}

func isPermanentReportError(err error) bool {
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	return statusErr.statusCode >= 400 && statusErr.statusCode < 500 &&
		statusErr.statusCode != http.StatusRequestTimeout &&
		statusErr.statusCode != http.StatusTooManyRequests
}

// Task represents a task assigned to Burrow from the Marshald task queue.
type Task struct {
	TaskID        string   `json:"task_id"`
	ClientAgentID string   `json:"client_agent_id,omitempty"`
	ServerAgentID string   `json:"server_agent_id,omitempty"`
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	Status        string   `json:"status"`
	Priority      string   `json:"priority,omitempty"`
	InputData     string   `json:"input_data,omitempty"`
	OutputData    string   `json:"output_data,omitempty"`
	Artifacts     []string `json:"artifacts,omitempty"`
}

// TaskHandler executes a claimed Marshald task and returns its output or an error.
type TaskHandler func(ctx context.Context, task Task) (string, error)

// Client handles Marshald registration, heartbeats, and task polling for Burrow.
type Client struct {
	marshaldURL string
	baseURL     *url.URL
	dataDir     string
	listenAddr  string
	token       string
	httpClient  *http.Client
	transport   *http.Transport
	reloader    *mtls.CertReloader
	tlsCertPath string
	tlsKeyPath  string
	tlsErr      error

	certMu      sync.Mutex
	certModTime time.Time
	keyModTime  time.Time

	keyMu sync.Mutex

	mu      sync.RWMutex
	agentID string
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

// NewClient creates a new Marshald client. Returns nil if marshaldURL is empty.
// When TLS credentials are configured via BURROW_TLS_CERT/KEY/CA or present at
// <dataDir>/svid/{cert.pem,key.pem,ca.pem}, the client wires a hot-reloading
// TLS 1.3 mTLS transport that automatically picks up rotated certificates on
// disk and requires HTTPS for initial requests and redirects. If explicit or
// partial TLS credentials fail to load (or marshaldURL is non-HTTPS when mTLS
// is configured), the client fails closed on all requests instead of falling
// back to system roots or cleartext HTTP. When MARSHALD_API_TOKEN is set, it is
// attached as a Bearer token on HTTPS requests only. Redirects are confined to
// the configured origin, and pull-worker task RPCs require authenticated HTTPS
// (mTLS credentials or MARSHALD_API_TOKEN).
func NewClient(marshaldURL, dataDir, listenAddr string) *Client {
	marshaldURL = strings.TrimRight(strings.TrimSpace(marshaldURL), "/")
	if marshaldURL == "" {
		return nil
	}
	dataDir = expandHomeDir(dataDir)
	token := strings.TrimSpace(os.Getenv("MARSHALD_API_TOKEN"))
	baseURL, baseParseErr := url.Parse(marshaldURL)

	var (
		rt        http.RoundTripper
		transport *http.Transport
	)
	tlsCfg, reloader, certPath, keyPath, certMod, keyMod, tlsErr := buildClientTLS(dataDir)
	if tlsErr == nil && tlsCfg != nil {
		if baseParseErr != nil || !strings.EqualFold(baseURL.Scheme, "https") {
			scheme := ""
			if baseURL != nil {
				scheme = baseURL.Scheme
			}
			tlsErr = fmt.Errorf("marshald: refusing non-HTTPS scheme %q when mTLS credentials are configured", scheme)
		}
	}
	if tlsErr != nil {
		slog.Error("marshald: TLS configuration error; client will fail closed", "err", tlsErr)
		rt = failClosedTransport{err: tlsErr}
	} else {
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = base.Clone()
		} else {
			transport = &http.Transport{}
		}
		if tlsCfg != nil {
			transport.TLSClientConfig = tlsCfg
		}
		rt = transport
	}

	requireHTTPS := (tlsErr == nil && tlsCfg != nil) || token != ""

	c := &Client{
		marshaldURL: marshaldURL,
		baseURL:     baseURL,
		dataDir:     dataDir,
		listenAddr:  listenAddr,
		token:       token,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: rt,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("marshald: stopped after 10 redirects")
				}
				if (requireHTTPS || req.Header.Get("Authorization") != "") && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("marshald: refusing redirect to non-HTTPS scheme %q", req.URL.Scheme)
				}
				if baseURL == nil || !sameOrigin(baseURL, req.URL) {
					return fmt.Errorf("marshald: refusing cross-origin redirect to %s://%s", req.URL.Scheme, req.URL.Host)
				}
				return nil
			},
		},
		transport:   transport,
		reloader:    reloader,
		tlsCertPath: certPath,
		tlsKeyPath:  keyPath,
		tlsErr:      tlsErr,
	}

	if tlsErr == nil && tlsCfg != nil && reloader != nil {
		c.certModTime = certMod
		c.keyModTime = keyMod
		origGetClientCert := tlsCfg.GetClientCertificate
		tlsCfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c.maybeReloadCert()
			return origGetClientCert(cri)
		}
	}

	if id := c.loadAgentID(); id != "" {
		c.agentID = id
	}
	return c
}

func expandHomeDir(dir string) string {
	if strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, dir[2:])
		}
	}
	return dir
}

func resolveTLSPaths(dataDir string) (certPath, keyPath, caPath string, configured bool, err error) {
	envCert := strings.TrimSpace(os.Getenv(tlsCertEnv))
	envKey := strings.TrimSpace(os.Getenv(tlsKeyEnv))
	envCA := strings.TrimSpace(os.Getenv(tlsCAEnv))
	if envCert != "" || envKey != "" || envCA != "" {
		if envCert == "" || envKey == "" || envCA == "" {
			return "", "", "", true, fmt.Errorf(
				"marshald: incomplete TLS configuration: %s, %s, and %s must all be set",
				tlsCertEnv, tlsKeyEnv, tlsCAEnv,
			)
		}
		return envCert, envKey, envCA, true, nil
	}
	if dataDir == "" {
		return "", "", "", false, nil
	}
	svidDir := filepath.Join(dataDir, "svid")
	c := filepath.Join(svidDir, "cert.pem")
	k := filepath.Join(svidDir, "key.pem")
	ca := filepath.Join(svidDir, "ca.pem")
	anyPresent := false
	for _, p := range []string{c, k, ca} {
		_, statErr := os.Stat(p)
		if statErr == nil {
			anyPresent = true
			break
		}
		if !os.IsNotExist(statErr) {
			return "", "", "", true, fmt.Errorf("marshald: stat SVID file %s: %w", p, statErr)
		}
	}
	if !anyPresent {
		return "", "", "", false, nil
	}
	return c, k, ca, true, nil
}

func buildClientTLS(dataDir string) (*tls.Config, *mtls.CertReloader, string, string, time.Time, time.Time, error) {
	certPath, keyPath, caPath, configured, err := resolveTLSPaths(dataDir)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, err
	}
	if !configured {
		return nil, nil, "", "", time.Time{}, time.Time{}, nil
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: read CA file %s: %w", caPath, err)
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: invalid CA PEM %s: %w", caPath, err)
	}
	var certMod, keyMod time.Time
	if ci, statErr := os.Stat(certPath); statErr == nil {
		certMod = ci.ModTime()
	}
	if ki, statErr := os.Stat(keyPath); statErr == nil {
		keyMod = ki.ModTime()
	}
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: load client cert/key (%s, %s): %w", certPath, keyPath, err)
	}
	cfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		return nil, nil, "", "", time.Time{}, time.Time{}, fmt.Errorf("marshald: build mTLS client config: %w", err)
	}
	return cfg, reloader, certPath, keyPath, certMod, keyMod, nil
}

func (c *Client) maybeReloadCert() {
	if c == nil || c.reloader == nil || c.tlsCertPath == "" || c.tlsKeyPath == "" {
		return
	}
	c.certMu.Lock()
	defer c.certMu.Unlock()
	cInfo, cErr := os.Stat(c.tlsCertPath)
	kInfo, kErr := os.Stat(c.tlsKeyPath)
	if cErr != nil || kErr != nil {
		return
	}
	cMod := cInfo.ModTime()
	kMod := kInfo.ModTime()
	if cMod.Equal(c.certModTime) && kMod.Equal(c.keyModTime) {
		return
	}
	if err := c.reloader.Reload(); err != nil {
		slog.Warn("marshald: failed to hot-reload mTLS certificate; keeping active cert", "err", err)
		return
	}
	c.certModTime = cMod
	c.keyModTime = kMod
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	slog.Info("marshald: hot-reloaded rotated mTLS certificate")
}

// ReloadCert reloads the client's leaf SVID certificate and key from disk.
func (c *Client) ReloadCert() error {
	if c == nil {
		return nil
	}
	if c.tlsErr != nil {
		return c.tlsErr
	}
	if c.reloader == nil {
		return nil
	}
	c.certMu.Lock()
	defer c.certMu.Unlock()
	var cMod, kMod time.Time
	if ci, err := os.Stat(c.tlsCertPath); err == nil {
		cMod = ci.ModTime()
	}
	if ki, err := os.Stat(c.tlsKeyPath); err == nil {
		kMod = ki.ModTime()
	}
	if err := c.reloader.Reload(); err != nil {
		return err
	}
	c.certModTime = cMod
	c.keyModTime = kMod
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	return nil
}

// AgentID returns the registered Marshald agent ID, or empty string if unknown.
func (c *Client) AgentID() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentID
}

func (c *Client) setAgentID(id string) {
	if c == nil || id == "" {
		return
	}
	c.mu.Lock()
	c.agentID = id
	c.mu.Unlock()
	c.saveAgentID(id)
}

func (c *Client) clearAgentID() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.agentID = ""
	c.mu.Unlock()
	c.clearPersistedAgentID()
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("marshald: nil client")
	}
	if c.tlsErr != nil {
		return nil, c.tlsErr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.maybeReloadCert()
	req, err := http.NewRequestWithContext(ctx, method, c.marshaldURL+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.reloader != nil && !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("marshald: refusing request over non-HTTPS scheme %q when mTLS is configured", req.URL.Scheme)
	}
	if c.token != "" {
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return nil, fmt.Errorf("marshald: refusing to send bearer token over non-HTTPS scheme %q", req.URL.Scheme)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.httpClient.Do(req)
}

// Register checks if Burrow is already registered in Marshald, and if not,
// registers it with a fresh Ed25519 keypair, persisting the assigned agent_id.
func (c *Client) Register() {
	c.RegisterContext(context.Background())
}

// RegisterContext registers Burrow with Marshald while respecting ctx cancellation.
func (c *Client) RegisterContext(ctx context.Context) {
	if c == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if c.tlsErr != nil {
		slog.Warn("marshald registration: aborted due to TLS config error", "err", c.tlsErr)
		return
	}
	if c.isRegistered(ctx) {
		slog.Info("burrow already registered in marshald", "agent_id", c.AgentID())
		return
	}
	if ctx.Err() != nil {
		return
	}
	pubHex, privHex, err := c.loadOrCreateKeyPair()
	if err != nil {
		slog.Warn("marshald registration: keypair error", "err", err)
		return
	}
	endpoint := os.Getenv(publicURLEnv)
	if endpoint == "" {
		endpoint = fmt.Sprintf("http://localhost%s", c.listenAddr)
	}
	owner := "system"
	name := unitName
	msg := fmt.Sprintf("%s|%s|%s", name, endpoint, owner)
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		slog.Warn("marshald registration: bad private key", "err", err)
		return
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), []byte(msg))
	sigHex := hex.EncodeToString(sig)
	body := map[string]interface{}{
		"name":        name,
		"description": "Network pivoting and tunneling tool with DNS/DoH/TCP transports",
		"capabilities": []map[string]string{
			{"name": "dns-tunnel", "description": "DNS-based tunneling transport"},
			{"name": "doh-tunnel", "description": "DNS-over-HTTPS tunneling transport"},
			{"name": "tcp-tunnel", "description": "TCP tunneling with relay chains"},
		},
		"skills":       []string{"tunneling", "pivoting", "dns", "socks", "mesh"},
		"endpoint":     endpoint,
		"protocols":    []string{"rest"},
		"owner":        owner,
		"input_modes":  []string{"application/json", "text/plain"},
		"output_modes": []string{"application/json"},
		"public_key":   pubHex,
		"signature":    sigHex,
	}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		slog.Warn("marshald registration: marshal error", "err", err)
		return
	}
	resp, err := c.do(ctx, http.MethodPost, "/agents", "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		var result struct {
			AgentID string `json:"agent_id"`
			Agent   struct {
				AgentID string `json:"agent_id"`
			} `json:"agent"`
		}
		if err := json.Unmarshal(data, &result); err == nil {
			agentID := result.Agent.AgentID
			if agentID == "" {
				agentID = result.AgentID
			}
			if agentID != "" {
				c.setAgentID(agentID)
			}
		}
		slog.Info("burrow registered in marshald", "agent_id", c.AgentID())
	} else {
		slog.Warn("marshald registration: unexpected status", "status", resp.StatusCode)
	}
}

func (c *Client) isRegistered(ctx context.Context) bool {
	resp, err := c.do(ctx, http.MethodGet, "/agents", "", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false
	}
	var agentList struct {
		Agents []struct {
			AgentID string `json:"agent_id"`
			Name    string `json:"name"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(data, &agentList); err != nil {
		return false
	}
	for _, a := range agentList.Agents {
		if a.Name == unitName {
			if a.AgentID != "" {
				c.setAgentID(a.AgentID)
			}
			return true
		}
	}
	return false
}

// Heartbeat posts a liveness heartbeat for the registered agent.
func (c *Client) Heartbeat(ctx context.Context) error {
	if c == nil {
		return errors.New("marshald: nil client")
	}
	agentID := c.AgentID()
	if agentID == "" {
		return errors.New("marshald: agent not registered")
	}
	path := fmt.Sprintf("/agents/%s/heartbeat", url.PathEscape(agentID))
	resp, err := c.do(ctx, http.MethodPost, path, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("marshald heartbeat: %w: HTTP 404: %s", errAgentNotFound, strings.TrimSpace(string(data)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("marshald heartbeat: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

// requireAuthenticatedHTTPS ensures worker/task traffic always runs over HTTPS
// with peer/client authentication (mTLS SVID or bearer token), keeping legacy
// HTTP registration separate from worker activation.
func (c *Client) requireAuthenticatedHTTPS(op string) error {
	if c == nil {
		return errors.New("marshald: nil client")
	}
	if c.tlsErr != nil {
		return c.tlsErr
	}
	if c.baseURL == nil || !strings.EqualFold(c.baseURL.Scheme, "https") {
		scheme := ""
		if c.baseURL != nil {
			scheme = c.baseURL.Scheme
		}
		return fmt.Errorf("marshald %s: requires HTTPS (got %q)", op, scheme)
	}
	if c.reloader == nil && c.token == "" {
		return fmt.Errorf("marshald %s: requires mTLS credentials or MARSHALD_API_TOKEN", op)
	}
	return nil
}

// PollPendingTasks fetches tasks assigned to this agent in "submitted" state.
func (c *Client) PollPendingTasks(ctx context.Context) ([]Task, error) {
	if err := c.requireAuthenticatedHTTPS("poll tasks"); err != nil {
		return nil, err
	}
	agentID := c.AgentID()
	if agentID == "" {
		return nil, errors.New("marshald: agent not registered")
	}
	path := fmt.Sprintf("/tasks?agent_id=%s&status=submitted&role=server", url.QueryEscape(agentID))
	resp, err := c.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("marshald poll tasks: %w: HTTP 404: %s", errAgentNotFound, strings.TrimSpace(string(data)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marshald poll tasks: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var payload struct {
		Tasks []Task `json:"tasks"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("marshald poll tasks: decode: %w", err)
	}
	return payload.Tasks, nil
}

// AcceptTask transitions a submitted task to "working" state.
func (c *Client) AcceptTask(ctx context.Context, taskID string) error {
	if err := c.requireAuthenticatedHTTPS("accept task"); err != nil {
		return err
	}
	if taskID == "" {
		return errors.New("marshald: empty task ID")
	}
	path := fmt.Sprintf("/tasks/%s/accept", url.PathEscape(taskID))
	resp, err := c.do(ctx, http.MethodPost, path, "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("marshald accept task %s: HTTP %d: %s", taskID, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

// CompleteTask marks a task as completed with the given output.
func (c *Client) CompleteTask(ctx context.Context, taskID, output string) error {
	return c.transitionTask(ctx, taskID, "complete", output)
}

// FailTask marks a task as failed with the given reason.
func (c *Client) FailTask(ctx context.Context, taskID, reason string) error {
	return c.transitionTask(ctx, taskID, "fail", reason)
}

func (c *Client) transitionTask(ctx context.Context, taskID, action, output string) error {
	if err := c.requireAuthenticatedHTTPS("task " + action); err != nil {
		return err
	}
	if taskID == "" {
		return errors.New("marshald: empty task ID")
	}
	jsonBody, err := json.Marshal(map[string]string{"output_data": output})
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/tasks/%s/%s", url.PathEscape(taskID), action)
	resp, err := c.do(ctx, http.MethodPost, path, "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{
			statusCode: resp.StatusCode,
			msg:        fmt.Sprintf("marshald task %s %s: HTTP %d: %s", taskID, action, resp.StatusCode, strings.TrimSpace(string(data))),
		}
	}
	return nil
}

const maxPendingReports = 64

type pendingReport struct {
	taskID    string
	completed bool
	payload   string
	attempts  int
	nextRetry time.Time
}

func reportBackoff(interval time.Duration, attempts int) time.Duration {
	base := interval
	if base <= 0 {
		base = 500 * time.Millisecond
	}
	if base > 2*time.Second {
		base = 2 * time.Second
	}
	d := base
	for i := 1; i < attempts && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

func hasPendingReport(pending []pendingReport, taskID string) bool {
	for _, p := range pending {
		if p.taskID == taskID {
			return true
		}
	}
	return false
}

// RunWorker periodically sends heartbeats, polls for pending tasks assigned to
// this agent, accepts each task, invokes handler, and reports completion or
// failure until ctx is cancelled. Terminal task reports that fail transiently
// are retained and retried with bounded backoff without re-running handler.
func (c *Client) RunWorker(ctx context.Context, interval time.Duration, handler TaskHandler) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := c.requireAuthenticatedHTTPS("worker"); err != nil {
		return err
	}
	if c.AgentID() == "" {
		c.RegisterContext(ctx)
	}

	flushTimeout := interval / 2
	if flushTimeout < 2*time.Second {
		flushTimeout = 2 * time.Second
	}
	if flushTimeout > 5*time.Second {
		flushTimeout = 5 * time.Second
	}

	var pending []pendingReport

	sendReport := func(repCtx context.Context, taskID string, completed bool, payload string) error {
		if completed {
			return c.CompleteTask(repCtx, taskID, payload)
		}
		return c.FailTask(repCtx, taskID, payload)
	}

	flushPending := func() {
		if len(pending) == 0 || ctx.Err() != nil {
			return
		}
		flushCtx, cancel := context.WithTimeout(ctx, flushTimeout)
		defer cancel()

		now := time.Now()
		var unattempted []pendingReport
		var deferred []pendingReport
		for i, p := range pending {
			if ctx.Err() != nil || flushCtx.Err() != nil {
				unattempted = append(unattempted, pending[i:]...)
				break
			}
			if now.Before(p.nextRetry) {
				deferred = append(deferred, p)
				continue
			}
			if err := sendReport(flushCtx, p.taskID, p.completed, p.payload); err != nil {
				if ctx.Err() != nil {
					unattempted = append(unattempted, pending[i:]...)
					break
				}
				if isPermanentReportError(err) {
					slog.Warn("marshald worker: terminal report permanently rejected; dropping",
						"task_id", p.taskID, "completed", p.completed, "attempts", p.attempts+1, "err", err)
					continue
				}
				p.attempts++
				p.nextRetry = time.Now().Add(reportBackoff(interval, p.attempts))
				slog.Warn("marshald worker: terminal report retry failed",
					"task_id", p.taskID, "completed", p.completed, "attempts", p.attempts, "err", err)
				deferred = append(deferred, p)
				continue
			}
		}
		remaining := pending[:0]
		remaining = append(remaining, unattempted...)
		remaining = append(remaining, deferred...)
		clear(pending[len(remaining):])
		pending = remaining
	}

	recordTerminal := func(taskID string, completed bool, payload string) {
		repCtx, cancel := context.WithTimeout(ctx, flushTimeout)
		err := sendReport(repCtx, taskID, completed, payload)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isPermanentReportError(err) {
				slog.Warn("marshald worker: terminal report permanently rejected; dropping",
					"task_id", taskID, "completed", completed, "err", err)
				return
			}
			slog.Warn("marshald worker: terminal report failed; queued for retry",
				"task_id", taskID, "completed", completed, "err", err)
			pending = append(pending, pendingReport{
				taskID:    taskID,
				completed: completed,
				payload:   payload,
				attempts:  1,
				nextRetry: time.Now().Add(reportBackoff(interval, 1)),
			})
		}
	}

	runOnce := func() {
		if ctx.Err() != nil {
			return
		}
		if c.AgentID() == "" {
			c.RegisterContext(ctx)
			if c.AgentID() == "" {
				return
			}
		}
		if err := c.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			if errors.Is(err, errAgentNotFound) {
				slog.Warn("marshald worker: cached agent ID rejected by server; re-registering", "err", err)
				c.clearAgentID()
				c.RegisterContext(ctx)
				if c.AgentID() == "" {
					return
				}
			} else {
				slog.Warn("marshald worker: heartbeat failed", "err", err)
			}
		}
		flushPending()
		if ctx.Err() != nil {
			return
		}
		if len(pending) >= maxPendingReports {
			slog.Warn("marshald worker: pending report backlog full; pausing task polling",
				"pending", len(pending), "limit", maxPendingReports)
			return
		}
		tasks, err := c.PollPendingTasks(ctx)
		if err != nil {
			if ctx.Err() == nil {
				if errors.Is(err, errAgentNotFound) {
					slog.Warn("marshald worker: poll returned agent not found; clearing cached ID", "err", err)
					c.clearAgentID()
					c.RegisterContext(ctx)
				} else {
					slog.Warn("marshald worker: poll failed", "err", err)
				}
			}
			return
		}
		for _, task := range tasks {
			if ctx.Err() != nil {
				return
			}
			if len(pending) >= maxPendingReports {
				slog.Warn("marshald worker: pending report backlog full; pausing task acceptance",
					"pending", len(pending), "limit", maxPendingReports)
				break
			}
			if hasPendingReport(pending, task.TaskID) {
				continue
			}
			if err := c.AcceptTask(ctx, task.TaskID); err != nil {
				slog.Warn("marshald worker: accept failed", "task_id", task.TaskID, "err", err)
				continue
			}
			if handler == nil {
				recordTerminal(task.TaskID, false, "no task handler configured")
				continue
			}
			output, err := handler(ctx, task)
			if err != nil {
				recordTerminal(task.TaskID, false, err.Error())
				continue
			}
			recordTerminal(task.TaskID, true, output)
		}
	}

	runOnce()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			runOnce()
		}
	}
}

type keyRecord struct {
	PublicKey   string `json:"public_key"`
	PrivateKey  string `json:"private_key"`
	AgentID     string `json:"agent_id,omitempty"`
	MarshaldURL string `json:"marshald_url,omitempty"`
}

func (c *Client) keyPath() string {
	return filepath.Join(c.dataDir, "marshald_key.json")
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".marshald-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *Client) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()

	keyFile := c.keyPath()
	data, err := os.ReadFile(keyFile)
	if err == nil {
		var kr keyRecord
		if json.Unmarshal(data, &kr) == nil && kr.PublicKey != "" && kr.PrivateKey != "" {
			return kr.PublicKey, kr.PrivateKey, nil
		}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", fmt.Errorf("generate keypair: %w", err)
	}
	pubHex = hex.EncodeToString(pub)
	privHex = hex.EncodeToString(priv)
	if c.dataDir != "" {
		kr := keyRecord{
			PublicKey:   pubHex,
			PrivateKey:  privHex,
			AgentID:     c.AgentID(),
			MarshaldURL: c.marshaldURL,
		}
		kpJSON, _ := json.MarshalIndent(kr, "", "  ")
		if writeErr := atomicWriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
			slog.Warn("marshald: could not persist keypair", "err", writeErr)
		}
	}
	return pubHex, privHex, nil
}

func (c *Client) loadAgentID() string {
	if c.dataDir == "" {
		return ""
	}
	c.keyMu.Lock()
	defer c.keyMu.Unlock()

	data, err := os.ReadFile(c.keyPath())
	if err != nil {
		return ""
	}
	var kr keyRecord
	if json.Unmarshal(data, &kr) != nil {
		return ""
	}
	if kr.MarshaldURL != "" && kr.MarshaldURL != c.marshaldURL {
		return ""
	}
	return kr.AgentID
}

func (c *Client) saveAgentID(agentID string) {
	if c.dataDir == "" || agentID == "" {
		return
	}
	c.keyMu.Lock()
	defer c.keyMu.Unlock()

	var kr keyRecord
	if data, err := os.ReadFile(c.keyPath()); err == nil {
		if unmarshalErr := json.Unmarshal(data, &kr); unmarshalErr != nil {
			slog.Warn("marshald: refusing to overwrite unreadable key record", "err", unmarshalErr)
			return
		}
	} else if !os.IsNotExist(err) {
		slog.Warn("marshald: could not read key record before update", "err", err)
		return
	}
	kr.AgentID = agentID
	kr.MarshaldURL = c.marshaldURL
	updated, err := json.MarshalIndent(kr, "", "  ")
	if err != nil {
		return
	}
	if writeErr := atomicWriteFile(c.keyPath(), updated, 0o600); writeErr != nil {
		slog.Warn("marshald: could not persist agent_id", "err", writeErr)
	}
}

func (c *Client) clearPersistedAgentID() {
	if c.dataDir == "" {
		return
	}
	c.keyMu.Lock()
	defer c.keyMu.Unlock()

	data, err := os.ReadFile(c.keyPath())
	if err != nil {
		return
	}
	var kr keyRecord
	if json.Unmarshal(data, &kr) != nil {
		return
	}
	kr.AgentID = ""
	kr.MarshaldURL = ""
	updated, err := json.MarshalIndent(kr, "", "  ")
	if err != nil {
		return
	}
	if writeErr := atomicWriteFile(c.keyPath(), updated, 0o600); writeErr != nil {
		slog.Warn("marshald: could not clear persisted agent_id", "err", writeErr)
	}
}
