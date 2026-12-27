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
	dataDir     string
	listenAddr  string
	token       string
	httpClient  *http.Client
	reloader    *mtls.CertReloader

	mu      sync.RWMutex
	agentID string
}

// NewClient creates a new Marshald client. Returns nil if marshaldURL is empty.
// When TLS credentials are configured via BURROW_TLS_CERT/KEY/CA or present at
// <dataDir>/svid/{cert.pem,key.pem,ca.pem}, the client wires a hot-reloading
// TLS 1.3 mTLS transport. When MARSHALD_API_TOKEN is set, it is attached as a
// Bearer token on every request.
func NewClient(marshaldURL, dataDir, listenAddr string) *Client {
	marshaldURL = strings.TrimRight(strings.TrimSpace(marshaldURL), "/")
	if marshaldURL == "" {
		return nil
	}
	dataDir = expandHomeDir(dataDir)

	var transport http.RoundTripper
	tlsCfg, reloader := buildClientTLS(dataDir)
	if tlsCfg != nil {
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			tr := base.Clone()
			tr.TLSClientConfig = tlsCfg
			transport = tr
		} else {
			transport = &http.Transport{TLSClientConfig: tlsCfg}
		}
	}

	c := &Client{
		marshaldURL: marshaldURL,
		dataDir:     dataDir,
		listenAddr:  listenAddr,
		token:       strings.TrimSpace(os.Getenv("MARSHALD_API_TOKEN")),
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		},
		reloader: reloader,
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

func resolveTLSPaths(dataDir string) (certPath, keyPath, caPath string) {
	certPath = strings.TrimSpace(os.Getenv(tlsCertEnv))
	keyPath = strings.TrimSpace(os.Getenv(tlsKeyEnv))
	caPath = strings.TrimSpace(os.Getenv(tlsCAEnv))
	if certPath != "" && keyPath != "" && caPath != "" {
		return certPath, keyPath, caPath
	}
	if dataDir == "" {
		return "", "", ""
	}
	svidDir := filepath.Join(dataDir, "svid")
	if certPath == "" {
		certPath = filepath.Join(svidDir, "cert.pem")
	}
	if keyPath == "" {
		keyPath = filepath.Join(svidDir, "key.pem")
	}
	if caPath == "" {
		caPath = filepath.Join(svidDir, "ca.pem")
	}
	return certPath, keyPath, caPath
}

func buildClientTLS(dataDir string) (*tls.Config, *mtls.CertReloader) {
	certPath, keyPath, caPath := resolveTLSPaths(dataDir)
	if certPath == "" || keyPath == "" || caPath == "" {
		return nil, nil
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		slog.Warn("marshald: invalid CA PEM", "path", caPath, "err", err)
		return nil, nil
	}
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		return nil, nil
	}
	cfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		slog.Warn("marshald: failed to build mTLS client config", "err", err)
		return nil, nil
	}
	return cfg, reloader
}

// ReloadCert reloads the client's leaf SVID certificate and key from disk.
func (c *Client) ReloadCert() error {
	if c == nil || c.reloader == nil {
		return nil
	}
	return c.reloader.Reload()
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

func (c *Client) do(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, method, c.marshaldURL+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.httpClient.Do(req)
}

// Register checks if Burrow is already registered in Marshald, and if not,
// registers it with a fresh Ed25519 keypair, persisting the assigned agent_id.
func (c *Client) Register() {
	if c == nil {
		return
	}
	if c.isRegistered() {
		slog.Info("burrow already registered in marshald", "agent_id", c.AgentID())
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
	resp, err := c.do(context.Background(), http.MethodPost, "/agents", "application/json", bytes.NewReader(jsonBody))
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

func (c *Client) isRegistered() bool {
	resp, err := c.do(context.Background(), http.MethodGet, "/agents", "", nil)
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
	if resp.StatusCode >= 400 {
		return fmt.Errorf("marshald heartbeat: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

// PollPendingTasks fetches tasks assigned to this agent in "submitted" state.
func (c *Client) PollPendingTasks(ctx context.Context) ([]Task, error) {
	if c == nil {
		return nil, errors.New("marshald: nil client")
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
	if resp.StatusCode >= 400 {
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
	if c == nil {
		return errors.New("marshald: nil client")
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
	if resp.StatusCode >= 400 {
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
	if c == nil {
		return errors.New("marshald: nil client")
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
	if resp.StatusCode >= 400 {
		return fmt.Errorf("marshald task %s %s: HTTP %d: %s", taskID, action, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

// RunWorker periodically sends heartbeats, polls for pending tasks assigned to
// this agent, accepts each task, invokes handler, and reports completion or
// failure until ctx is cancelled.
func (c *Client) RunWorker(ctx context.Context, interval time.Duration, handler TaskHandler) error {
	if c == nil {
		return nil
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if c.AgentID() == "" {
		c.Register()
	}

	runOnce := func() {
		if ctx.Err() != nil {
			return
		}
		if c.AgentID() == "" {
			c.Register()
			if c.AgentID() == "" {
				return
			}
		}
		if err := c.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("marshald worker: heartbeat failed", "err", err)
		}
		tasks, err := c.PollPendingTasks(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("marshald worker: poll failed", "err", err)
			}
			return
		}
		for _, task := range tasks {
			if ctx.Err() != nil {
				return
			}
			if err := c.AcceptTask(ctx, task.TaskID); err != nil {
				slog.Warn("marshald worker: accept failed", "task_id", task.TaskID, "err", err)
				continue
			}
			if handler == nil {
				if err := c.FailTask(ctx, task.TaskID, "no task handler configured"); err != nil {
					slog.Warn("marshald worker: fail report failed", "task_id", task.TaskID, "err", err)
				}
				continue
			}
			output, err := handler(ctx, task)
			if err != nil {
				if failErr := c.FailTask(ctx, task.TaskID, err.Error()); failErr != nil {
					slog.Warn("marshald worker: fail report failed", "task_id", task.TaskID, "err", failErr)
				}
				continue
			}
			if compErr := c.CompleteTask(ctx, task.TaskID, output); compErr != nil {
				slog.Warn("marshald worker: complete report failed", "task_id", task.TaskID, "err", compErr)
			}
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
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
	AgentID    string `json:"agent_id,omitempty"`
}

func (c *Client) keyPath() string {
	return filepath.Join(c.dataDir, "marshald_key.json")
}

func (c *Client) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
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
		_ = os.MkdirAll(c.dataDir, 0o700)
		kr := keyRecord{
			PublicKey:  pubHex,
			PrivateKey: privHex,
			AgentID:    c.AgentID(),
		}
		kpJSON, _ := json.MarshalIndent(kr, "", "  ")
		if writeErr := os.WriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
			slog.Warn("marshald: could not persist keypair", "err", writeErr)
		}
	}
	return pubHex, privHex, nil
}

func (c *Client) loadAgentID() string {
	if c.dataDir == "" {
		return ""
	}
	data, err := os.ReadFile(c.keyPath())
	if err != nil {
		return ""
	}
	var kr keyRecord
	if json.Unmarshal(data, &kr) != nil {
		return ""
	}
	return kr.AgentID
}

func (c *Client) saveAgentID(agentID string) {
	if c.dataDir == "" || agentID == "" {
		return
	}
	_ = os.MkdirAll(c.dataDir, 0o700)
	var kr keyRecord
	if data, err := os.ReadFile(c.keyPath()); err == nil {
		_ = json.Unmarshal(data, &kr)
	}
	kr.AgentID = agentID
	updated, err := json.MarshalIndent(kr, "", "  ")
	if err != nil {
		return
	}
	if writeErr := os.WriteFile(c.keyPath(), updated, 0o600); writeErr != nil {
		slog.Warn("marshald: could not persist agent_id", "err", writeErr)
	}
}
