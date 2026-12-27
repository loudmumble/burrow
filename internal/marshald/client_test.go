package marshald

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
	"github.com/loudmumble/mtls-core/mtls"
)

func writeSVIDFiles(t *testing.T, dir string, certPEM, keyPEM, caPEM []byte) (certPath, keyPath, caPath string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	caPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return certPath, keyPath, caPath
}

func issueTestCerts(t *testing.T, ca *certgen.CA) (srvCert, srvKey, cliCert, cliKey []byte) {
	t.Helper()
	var err error
	srvCert, srvKey, err = ca.Issue(
		"marshald",
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		12*time.Hour,
	)
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	spiffeURI, err := url.Parse("spiffe://fleet/agent/" + unitName)
	if err != nil {
		t.Fatalf("parse spiffe URI: %v", err)
	}
	cliCert, cliKey, err = ca.IssueURI(
		unitName,
		nil,
		nil,
		[]*url.URL{spiffeURI},
		12*time.Hour,
	)
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}
	return srvCert, srvKey, cliCert, cliKey
}

func TestClientMTLSRegisterPollAcceptCompleteHeartbeat(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "test-bearer-token")

	ca, err := certgen.NewCA("fleet-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvCert, srvKey, cliCert, cliKey := issueTestCerts(t, ca)
	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}

	const wantAgentID = "agent-burrow-001"

	var (
		mu             sync.Mutex
		registered     bool
		registerCalls  int
		heartbeatCalls int
		tasks          = map[string]*Task{
			"task-1": {
				TaskID:        "task-1",
				ServerAgentID: wantAgentID,
				Title:         "open-tunnel",
				Description:   "establish dns relay",
				Status:        "submitted",
				InputData:     `{"target":"10.0.0.5"}`,
			},
		}
		completedOutput string
		failedReason    string
		bothTerminalCh  = make(chan struct{})
		bothTerminal    sync.Once
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/agents", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "TLS 1.3 required", http.StatusForbidden)
			return
		}
		id, err := mtls.PeerIdentity(r.TLS)
		if err != nil || id.Name != unitName {
			http.Error(w, "invalid peer identity", http.StatusForbidden)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-bearer-token" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			agents := []map[string]string{}
			if registered {
				agents = append(agents, map[string]string{"agent_id": wantAgentID, "name": unitName})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"agents": agents})
		case http.MethodPost:
			var req struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name != unitName {
				http.Error(w, "bad agent payload", http.StatusBadRequest)
				return
			}
			registered = true
			registerCalls++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"agent": map[string]string{"agent_id": wantAgentID, "name": unitName},
			})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/agents/"+wantAgentID+"/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-bearer-token" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		heartbeatCalls++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Heartbeat recorded"})
	})

	mux.HandleFunc("/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("agent_id") != wantAgentID || r.URL.Query().Get("status") != "submitted" {
			http.Error(w, "unexpected query", http.StatusBadRequest)
			return
		}
		mu.Lock()
		var pending []Task
		for _, tk := range tasks {
			if tk.Status == "submitted" {
				pending = append(pending, *tk)
			}
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"tasks": pending})
	})

	mux.HandleFunc("/tasks/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		taskID, action := parts[0], parts[1]
		mu.Lock()
		defer mu.Unlock()
		tk, ok := tasks[taskID]
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch action {
		case "accept":
			if tk.Status != "submitted" {
				http.Error(w, "invalid state", http.StatusBadRequest)
				return
			}
			tk.Status = "working"
		case "complete":
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			tk.Status = "completed"
			tk.OutputData = body.OutputData
			completedOutput = body.OutputData
		case "fail":
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			tk.Status = "failed"
			tk.OutputData = body.OutputData
			failedReason = body.OutputData
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"task": tk})
		if t2, ok2 := tasks["task-2"]; ok2 && t2.Status == "completed" {
			if t3, ok3 := tasks["task-3"]; ok3 && t3.Status == "failed" {
				bothTerminal.Do(func() { close(bothTerminalCh) })
			}
		}
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	dataDir := t.TempDir()
	writeSVIDFiles(t, filepath.Join(dataDir, "svid"), cliCert, cliKey, ca.CertPEM)

	client := NewClient(srv.URL, dataDir, ":9100")
	if client == nil {
		t.Fatal("NewClient returned nil")
	}

	// 1. Register over mTLS and persist agent_id.
	client.Register()
	if got := client.AgentID(); got != wantAgentID {
		t.Fatalf("AgentID() = %q, want %q", got, wantAgentID)
	}

	// Verify agent_id persisted to disk and reused on a fresh client + idempotent Register.
	client2 := NewClient(srv.URL, dataDir, ":9100")
	if got := client2.AgentID(); got != wantAgentID {
		t.Fatalf("reloaded client AgentID() = %q, want %q", got, wantAgentID)
	}
	client2.Register()
	mu.Lock()
	regCalls := registerCalls
	mu.Unlock()
	if regCalls != 1 {
		t.Fatalf("expected 1 POST /agents call, got %d", regCalls)
	}

	ctx := context.Background()

	// 2. Heartbeat over mTLS.
	if err := client.Heartbeat(ctx); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}

	// 3. Poll pending tasks, accept, and complete.
	pending, err := client.PollPendingTasks(ctx)
	if err != nil {
		t.Fatalf("PollPendingTasks: %v", err)
	}
	if len(pending) != 1 || pending[0].TaskID != "task-1" {
		t.Fatalf("unexpected pending tasks: %+v", pending)
	}
	if err := client.AcceptTask(ctx, pending[0].TaskID); err != nil {
		t.Fatalf("AcceptTask: %v", err)
	}
	if err := client.CompleteTask(ctx, pending[0].TaskID, "tunnel-established"); err != nil {
		t.Fatalf("CompleteTask: %v", err)
	}

	mu.Lock()
	if tasks["task-1"].Status != "completed" || completedOutput != "tunnel-established" {
		mu.Unlock()
		t.Fatalf("task-1 state=%q output=%q, want completed / tunnel-established", tasks["task-1"].Status, completedOutput)
	}
	// Enqueue two more tasks to exercise RunWorker (one completes, one fails).
	tasks["task-2"] = &Task{TaskID: "task-2", ServerAgentID: wantAgentID, Title: "worker-ok", Status: "submitted"}
	tasks["task-3"] = &Task{TaskID: "task-3", ServerAgentID: wantAgentID, Title: "worker-fail", Status: "submitted"}
	mu.Unlock()

	workerCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- client.RunWorker(workerCtx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			if task.TaskID == "task-3" {
				return "", errors.New("boom")
			}
			return "worker-done:" + task.TaskID, nil
		})
	}()

	select {
	case <-bothTerminalCh:
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("worker did not report both terminal task states within timeout")
	}

	select {
	case err := <-doneCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunWorker returned %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunWorker did not finish within timeout")
	}

	mu.Lock()
	defer mu.Unlock()
	if tasks["task-2"].Status != "completed" || tasks["task-2"].OutputData != "worker-done:task-2" {
		t.Fatalf("task-2 = %+v, want completed", tasks["task-2"])
	}
	if tasks["task-3"].Status != "failed" || failedReason != "boom" {
		t.Fatalf("task-3 = %+v, failedReason=%q, want failed/boom", tasks["task-3"], failedReason)
	}
	if heartbeatCalls < 2 {
		t.Fatalf("heartbeatCalls = %d, want >= 2", heartbeatCalls)
	}
}

func TestClientMTLSEnvVarCredentials(t *testing.T) {
	ca, err := certgen.NewCA("fleet-env-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvCert, srvKey, cliCert, cliKey := issueTestCerts(t, ca)
	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agents" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"agents": []map[string]string{{"agent_id": "agent-env-1", "name": unitName}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	certDir := t.TempDir()
	certPath, keyPath, caPath := writeSVIDFiles(t, certDir, cliCert, cliKey, ca.CertPEM)
	t.Setenv(tlsCertEnv, certPath)
	t.Setenv(tlsKeyEnv, keyPath)
	t.Setenv(tlsCAEnv, caPath)
	t.Setenv("MARSHALD_API_TOKEN", "")

	// Use a separate empty dataDir so only env vars provide TLS credentials.
	client := NewClient(srv.URL, t.TempDir(), "")
	client.Register()
	if got := client.AgentID(); got != "agent-env-1" {
		t.Fatalf("AgentID() from GET /agents = %q, want %q", got, "agent-env-1")
	}
}

func TestClientMTLSRejectsUntrustedRogueCA(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")

	trustedCA, err := certgen.NewCA("trusted-fleet", 24*time.Hour)
	if err != nil {
		t.Fatalf("trusted NewCA: %v", err)
	}
	rogueCA, err := certgen.NewCA("rogue-attacker", 24*time.Hour)
	if err != nil {
		t.Fatalf("rogue NewCA: %v", err)
	}

	_, _, cliCert, cliKey := issueTestCerts(t, trustedCA)
	rogueSrvCert, rogueSrvKey, _, _ := issueTestCerts(t, rogueCA)

	// Server presents a cert signed by rogueCA while trusting trustedCA for clients,
	// so the client MUST reject the untrusted server CA during TLS handshake.
	rogueSrvTLS, err := mtls.ServerConfig(rogueSrvCert, rogueSrvKey, trustedCA.Pool())
	if err != nil {
		t.Fatalf("rogue ServerConfig: %v", err)
	}

	var serverHits int
	var mu sync.Mutex
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		serverHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = rogueSrvTLS
	srv.StartTLS()
	defer srv.Close()

	dataDir := t.TempDir()
	writeSVIDFiles(t, filepath.Join(dataDir, "svid"), cliCert, cliKey, trustedCA.CertPEM)

	client := NewClient(srv.URL, dataDir, "")
	client.Register()
	if got := client.AgentID(); got != "" {
		t.Fatalf("expected empty agent ID against rogue CA, got %q", got)
	}

	// Pre-seed an agent ID so Heartbeat and PollPendingTasks attempt an actual TLS call.
	client.setAgentID("agent-test")
	if err := client.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected Heartbeat to fail against rogue CA server, got nil")
	}
	if _, err := client.PollPendingTasks(context.Background()); err == nil {
		t.Fatal("expected PollPendingTasks to fail against rogue CA server, got nil")
	}

	mu.Lock()
	hits := serverHits
	mu.Unlock()
	if hits != 0 {
		t.Fatalf("rogue server received %d HTTP requests; expected 0 (TLS handshake must fail)", hits)
	}
}

func TestClientTLSFailsClosedOnInvalidOrPartialConfig(t *testing.T) {
	t.Setenv("MARSHALD_API_TOKEN", "")
	var hits int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Case 1: Partial TLS env vars (only cert set) must fail closed and not fall back to default transport.
	t.Run("partial_env_vars", func(t *testing.T) {
		t.Setenv(tlsCertEnv, "/tmp/does-not-exist-cert.pem")
		t.Setenv(tlsKeyEnv, "")
		t.Setenv(tlsCAEnv, "")

		c := NewClient(srv.URL, t.TempDir(), "")
		c.setAgentID("agent-1")
		if err := c.Heartbeat(context.Background()); err == nil {
			t.Fatal("expected Heartbeat to fail closed on partial TLS env vars")
		}
		if err := c.ReloadCert(); err == nil {
			t.Fatal("expected ReloadCert to report TLS setup error on partial TLS env vars")
		}
	})

	// Case 2: All env vars set, but CA file unreadable must fail closed.
	t.Run("unreadable_ca_file", func(t *testing.T) {
		ca, err := certgen.NewCA("fleet-err", 24*time.Hour)
		if err != nil {
			t.Fatalf("NewCA: %v", err)
		}
		_, _, cliCert, cliKey := issueTestCerts(t, ca)
		dir := t.TempDir()
		certPath, keyPath, _ := writeSVIDFiles(t, dir, cliCert, cliKey, ca.CertPEM)
		t.Setenv(tlsCertEnv, certPath)
		t.Setenv(tlsKeyEnv, keyPath)
		t.Setenv(tlsCAEnv, filepath.Join(dir, "missing-ca.pem"))

		c := NewClient(srv.URL, t.TempDir(), "")
		c.setAgentID("agent-1")
		if err := c.Heartbeat(context.Background()); err == nil {
			t.Fatal("expected Heartbeat to fail closed on unreadable CA file")
		}
		if err := c.ReloadCert(); err == nil {
			t.Fatal("expected ReloadCert to report TLS setup error on unreadable CA file")
		}
	})

	mu.Lock()
	gotHits := hits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("server received %d requests despite failed TLS config; want 0", gotHits)
	}
}

func TestClientRefusesBearerTokenOverCleartextHTTPAndDowngradeRedirect(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "super-secret-token")

	var httpHits int
	var mu sync.Mutex
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		httpHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	// 1. Direct plain HTTP request with bearer token must fail closed.
	c := NewClient(httpSrv.URL, t.TempDir(), "")
	c.setAgentID("agent-1")
	if err := c.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected Heartbeat over cleartext HTTP with bearer token to fail")
	}

	// 2. HTTPS -> HTTP downgrade redirect must also be rejected.
	ca, err := certgen.NewCA("fleet-redir", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvCert, srvKey, cliCert, cliKey := issueTestCerts(t, ca)
	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpSrv.URL+r.URL.Path, http.StatusFound)
	}))
	httpsSrv.TLS = srvTLS
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	dataDir := t.TempDir()
	writeSVIDFiles(t, filepath.Join(dataDir, "svid"), cliCert, cliKey, ca.CertPEM)
	cHTTPS := NewClient(httpsSrv.URL, dataDir, "")
	cHTTPS.setAgentID("agent-1")
	if err := cHTTPS.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected HTTPS->HTTP redirect with bearer token to fail")
	}

	mu.Lock()
	gotHits := httpHits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("cleartext HTTP server received %d requests; want 0", gotHits)
	}
}

func TestClientAutoHotReloadsRotatedCertificate(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	ca, err := certgen.NewCA("fleet-rotate", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvCert, srvKey, cliCert1, cliKey1 := issueTestCerts(t, ca)
	_, _, cliCert2, cliKey2 := issueTestCerts(t, ca)
	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}

	var mu sync.Mutex
	var seenSerials []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			mu.Lock()
			seenSerials = append(seenSerials, r.TLS.PeerCertificates[0].SerialNumber.String())
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	dataDir := t.TempDir()
	svidDir := filepath.Join(dataDir, "svid")
	certPath, keyPath, _ := writeSVIDFiles(t, svidDir, cliCert1, cliKey1, ca.CertPEM)

	c := NewClient(srv.URL, dataDir, "")
	c.setAgentID("agent-rotate")
	if err := c.Heartbeat(context.Background()); err != nil {
		t.Fatalf("initial Heartbeat: %v", err)
	}

	// Rotate cert + key on disk with a future mtime (without calling ReloadCert).
	if err := os.WriteFile(certPath, cliCert2, 0o644); err != nil {
		t.Fatalf("write rotated cert: %v", err)
	}
	if err := os.WriteFile(keyPath, cliKey2, 0o600); err != nil {
		t.Fatalf("write rotated key: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(certPath, future, future); err != nil {
		t.Fatalf("chtimes cert: %v", err)
	}
	if err := os.Chtimes(keyPath, future, future); err != nil {
		t.Fatalf("chtimes key: %v", err)
	}

	if err := c.Heartbeat(context.Background()); err != nil {
		t.Fatalf("post-rotation Heartbeat: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenSerials) != 2 {
		t.Fatalf("seenSerials = %v, want 2 entries", seenSerials)
	}
	if seenSerials[0] == seenSerials[1] {
		t.Fatalf("expected rotated certificate serial to change, both were %s", seenSerials[0])
	}
}

func TestClientRunWorkerRetriesFailedTerminalReports(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "worker-retry-token")

	var (
		mu              sync.Mutex
		completeTries   int
		failTries       int
		handlerRuns     = map[string]int{}
		taskStates      = map[string]string{"t-ok": "submitted", "t-err": "submitted"}
		completedOutput string
		failedOutput    string
		allDoneCh       = make(chan struct{})
		allDoneOnce     sync.Once
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/tasks":
			var out []Task
			for id, st := range taskStates {
				if st == "submitted" {
					out = append(out, Task{TaskID: id, Title: id, Status: st})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"tasks": out})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/accept"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/accept")
			taskStates[id] = "working"
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
			completeTries++
			if completeTries == 1 {
				http.Error(w, "transient unavailable", http.StatusServiceUnavailable)
				return
			}
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/complete")
			taskStates[id] = "completed"
			completedOutput = body.OutputData
			w.WriteHeader(http.StatusOK)
			if taskStates["t-ok"] == "completed" && taskStates["t-err"] == "failed" {
				allDoneOnce.Do(func() { close(allDoneCh) })
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/fail"):
			failTries++
			if failTries == 1 {
				http.Error(w, "transient unavailable", http.StatusServiceUnavailable)
				return
			}
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/fail")
			taskStates[id] = "failed"
			failedOutput = body.OutputData
			w.WriteHeader(http.StatusOK)
			if taskStates["t-ok"] == "completed" && taskStates["t-err"] == "failed" {
				allDoneOnce.Do(func() { close(allDoneCh) })
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, t.TempDir(), "")
	c.httpClient.Transport = srv.Client().Transport
	c.setAgentID("agent-retry-1")

	workerCtx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- c.RunWorker(workerCtx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			mu.Lock()
			handlerRuns[task.TaskID]++
			mu.Unlock()
			if task.TaskID == "t-err" {
				return "", errors.New("handler-failed")
			}
			return "preserved-output", nil
		})
	}()

	select {
	case <-allDoneCh:
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for retried terminal task reports")
	}
	<-doneCh

	mu.Lock()
	defer mu.Unlock()
	if handlerRuns["t-ok"] != 1 || handlerRuns["t-err"] != 1 {
		t.Fatalf("expected each handler to run once, got %v", handlerRuns)
	}
	if completeTries < 2 || failTries < 2 {
		t.Fatalf("expected retries on 503, got completeTries=%d failTries=%d", completeTries, failTries)
	}
	if completedOutput != "preserved-output" || failedOutput != "handler-failed" {
		t.Fatalf("unexpected outputs: completed=%q failed=%q", completedOutput, failedOutput)
	}
}

func TestClientRejectsNon2xxAndRespectsCanceledContextAndScopesCachedAgentID(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "test-auth-token")

	// 1. Non-2xx (e.g. 302 without Location) must be rejected by task/heartbeat methods.
	redirNoLoc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	}))
	defer redirNoLoc.Close()

	c := NewClient(redirNoLoc.URL, t.TempDir(), "")
	c.httpClient.Transport = redirNoLoc.Client().Transport
	c.setAgentID("agent-302")
	if err := c.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected Heartbeat to reject HTTP 302 without Location")
	}
	if _, err := c.PollPendingTasks(context.Background()); err == nil {
		t.Fatal("expected PollPendingTasks to reject HTTP 302 without Location")
	}
	if err := c.AcceptTask(context.Background(), "t-1"); err == nil {
		t.Fatal("expected AcceptTask to reject HTTP 302 without Location")
	}
	if err := c.CompleteTask(context.Background(), "t-1", "out"); err == nil {
		t.Fatal("expected CompleteTask to reject HTTP 302 without Location")
	}
	if err := c.FailTask(context.Background(), "t-1", "err"); err == nil {
		t.Fatal("expected FailTask to reject HTTP 302 without Location")
	}

	// 2. Pre-canceled context in RunWorker must not issue registration requests.
	var regHits int
	var mu sync.Mutex
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		regHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer regSrv.Close()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cCanceled := NewClient(regSrv.URL, t.TempDir(), "")
	cCanceled.httpClient.Transport = regSrv.Client().Transport
	if err := cCanceled.RunWorker(canceledCtx, 15*time.Millisecond, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	mu.Lock()
	gotRegHits := regHits
	mu.Unlock()
	if gotRegHits != 0 {
		t.Fatalf("expected 0 registration requests on canceled context, got %d", gotRegHits)
	}

	// 3. Cached agent ID is scoped by marshaldURL and atomic saveAgentID preserves keypair.
	dataDir := t.TempDir()
	c1 := NewClient("https://marshald-a.local:9000", dataDir, "")
	pub1, priv1, err := c1.loadOrCreateKeyPair()
	if err != nil {
		t.Fatalf("loadOrCreateKeyPair: %v", err)
	}
	c1.setAgentID("agent-from-a")

	// Verify keypair was preserved after saveAgentID.
	pub2, priv2, err := c1.loadOrCreateKeyPair()
	if err != nil || pub2 != pub1 || priv2 != priv1 {
		t.Fatalf("keypair altered by saveAgentID: err=%v pubMatch=%v privMatch=%v", err, pub2 == pub1, priv2 == priv1)
	}

	// Same URL reloads cached agent ID.
	c1Again := NewClient("https://marshald-a.local:9000", dataDir, "")
	if got := c1Again.AgentID(); got != "agent-from-a" {
		t.Fatalf("same URL AgentID() = %q, want agent-from-a", got)
	}

	// Different URL must NOT adopt stale agent ID from server A.
	c2 := NewClient("https://marshald-b.local:9000", dataDir, "")
	if got := c2.AgentID(); got != "" {
		t.Fatalf("different URL AgentID() = %q, want empty", got)
	}

	// 4. Stale cached agent ID invalidated on 404 heartbeat triggers re-registration in RunWorker.
	var reRegMu sync.Mutex
	reRegistered := make(chan struct{})
	var reRegOnce sync.Once
	reRegSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reRegMu.Lock()
		defer reRegMu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/agents/stale-id/heartbeat":
			http.NotFound(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/agents":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"agents": []interface{}{}})
		case r.Method == http.MethodPost && r.URL.Path == "/agents":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"agent": map[string]string{"agent_id": "fresh-id", "name": unitName},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/agents/fresh-id/heartbeat":
			w.WriteHeader(http.StatusOK)
			reRegOnce.Do(func() { close(reRegistered) })
		case r.Method == http.MethodGet && r.URL.Path == "/tasks":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"tasks": []interface{}{}})
			if r.URL.Query().Get("agent_id") == "fresh-id" {
				reRegOnce.Do(func() { close(reRegistered) })
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer reRegSrv.Close()

	cStale := NewClient(reRegSrv.URL, t.TempDir(), "")
	cStale.httpClient.Transport = reRegSrv.Client().Transport
	cStale.setAgentID("stale-id")
	staleCtx, staleCancel := context.WithCancel(context.Background())
	staleDone := make(chan error, 1)
	go func() {
		staleDone <- cStale.RunWorker(staleCtx, 15*time.Millisecond, nil)
	}()
	select {
	case <-reRegistered:
		staleCancel()
	case <-time.After(3 * time.Second):
		staleCancel()
		t.Fatal("timed out waiting for worker to re-register after 404 heartbeat")
	}
	<-staleDone
	if got := cStale.AgentID(); got != "fresh-id" {
		t.Fatalf("AgentID() after 404 re-register = %q, want fresh-id", got)
	}
}

func TestClientMTLSRequiresHTTPSWithoutToken(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	ca, err := certgen.NewCA("fleet-https-only", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvCert, srvKey, cliCert, cliKey := issueTestCerts(t, ca)
	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}

	var httpHits int
	var mu sync.Mutex
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		httpHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	dataDir := t.TempDir()
	writeSVIDFiles(t, filepath.Join(dataDir, "svid"), cliCert, cliKey, ca.CertPEM)

	// 1. Direct plain HTTP URL with mTLS credentials and no token must fail closed.
	cHTTP := NewClient(httpSrv.URL, dataDir, "")
	cHTTP.setAgentID("agent-mtls-http")
	if err := cHTTP.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected Heartbeat over cleartext HTTP with mTLS credentials to fail")
	}

	// 2. HTTPS -> HTTP downgrade redirect with mTLS credentials and no token must fail.
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpSrv.URL+r.URL.Path, http.StatusFound)
	}))
	httpsSrv.TLS = srvTLS
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	cHTTPS := NewClient(httpsSrv.URL, dataDir, "")
	cHTTPS.setAgentID("agent-mtls-redir")
	if err := cHTTPS.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected HTTPS->HTTP redirect with mTLS credentials to fail")
	}

	mu.Lock()
	gotHits := httpHits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("cleartext HTTP server received %d requests; want 0", gotHits)
	}
}

func TestClientRunWorkerDropsPermanent4xxTerminalReports(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "worker-4xx-token")

	for _, code := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusConflict} {
		if !isPermanentReportError(&httpStatusError{statusCode: code, msg: "perm"}) {
			t.Fatalf("expected HTTP %d to be treated as permanent", code)
		}
	}
	for _, code := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		if isPermanentReportError(&httpStatusError{statusCode: code, msg: "retryable"}) {
			t.Fatalf("expected HTTP %d to be treated as retryable", code)
		}
	}

	var (
		mu         sync.Mutex
		taskStates = map[string]string{"t-perm": "submitted", "t-retry": "submitted"}
		permTries  int
		retryTries int
		doneCh     = make(chan struct{})
		doneOnce   sync.Once
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/tasks":
			var out []Task
			for id, st := range taskStates {
				if st == "submitted" {
					out = append(out, Task{TaskID: id, Title: id, Status: st})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"tasks": out})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/accept"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/accept")
			taskStates[id] = "working"
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/tasks/"), "/complete")
			if id == "t-perm" {
				permTries++
				http.Error(w, "already terminal", http.StatusConflict)
				return
			}
			retryTries++
			if retryTries == 1 {
				http.Error(w, "rate limited", http.StatusTooManyRequests)
				return
			}
			taskStates[id] = "completed"
			w.WriteHeader(http.StatusOK)
			doneOnce.Do(func() { close(doneCh) })
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, t.TempDir(), "")
	c.httpClient.Transport = srv.Client().Transport
	c.setAgentID("agent-perm-drop")

	workerCtx, cancel := context.WithCancel(context.Background())
	workerDone := make(chan error, 1)
	go func() {
		workerDone <- c.RunWorker(workerCtx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			return "ok:" + task.TaskID, nil
		})
	}()

	select {
	case <-doneCh:
		time.Sleep(60 * time.Millisecond)
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for retryable report delivery")
	}
	<-workerDone

	mu.Lock()
	defer mu.Unlock()
	if permTries != 1 {
		t.Fatalf("expected permanently rejected 409 report to be attempted once, got %d", permTries)
	}
	if retryTries < 2 {
		t.Fatalf("expected 429 report to be retried, got %d attempts", retryTries)
	}
}

func TestClientWorkerRequiresAuthenticatedHTTPS(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	var (
		mu          sync.Mutex
		regRequests int
		taskHits    int
	)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/tasks") {
			taskHits++
		}
		if r.URL.Path == "/agents" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"agents": []interface{}{}})
			return
		}
		if r.URL.Path == "/agents" && r.Method == http.MethodPost {
			regRequests++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"agent": map[string]string{"agent_id": "legacy-http-agent", "name": unitName},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	// 1. Legacy HTTP registration without mTLS/token still works,
	//    while worker and task RPCs fail closed without issuing task requests.
	cHTTP := NewClient(httpSrv.URL, t.TempDir(), "")
	cHTTP.RegisterContext(context.Background())
	if got := cHTTP.AgentID(); got != "legacy-http-agent" {
		t.Fatalf("legacy HTTP RegisterContext AgentID() = %q, want legacy-http-agent", got)
	}
	if err := cHTTP.RunWorker(context.Background(), 15*time.Millisecond, nil); err == nil {
		t.Fatal("expected RunWorker to fail closed over cleartext HTTP")
	}
	if _, err := cHTTP.PollPendingTasks(context.Background()); err == nil {
		t.Fatal("expected PollPendingTasks to fail closed over cleartext HTTP")
	}
	if err := cHTTP.AcceptTask(context.Background(), "t-1"); err == nil {
		t.Fatal("expected AcceptTask to fail closed over cleartext HTTP")
	}
	if err := cHTTP.CompleteTask(context.Background(), "t-1", "out"); err == nil {
		t.Fatal("expected CompleteTask to fail closed over cleartext HTTP")
	}
	if err := cHTTP.FailTask(context.Background(), "t-1", "err"); err == nil {
		t.Fatal("expected FailTask to fail closed over cleartext HTTP")
	}
	mu.Lock()
	gotTaskHits := taskHits
	mu.Unlock()
	if gotTaskHits != 0 {
		t.Fatalf("expected 0 task requests over cleartext HTTP, got %d", gotTaskHits)
	}

	// 2. Unauthenticated HTTPS (no mTLS credentials and no bearer token) must also fail closed for worker traffic.
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request on unauthenticated HTTPS worker: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpsSrv.Close()

	cUnauthHTTPS := NewClient(httpsSrv.URL, t.TempDir(), "")
	cUnauthHTTPS.httpClient.Transport = httpsSrv.Client().Transport
	cUnauthHTTPS.setAgentID("unauth-https-agent")
	if err := cUnauthHTTPS.RunWorker(context.Background(), 15*time.Millisecond, nil); err == nil {
		t.Fatal("expected RunWorker to fail closed on HTTPS without mTLS or bearer token")
	}
	if _, err := cUnauthHTTPS.PollPendingTasks(context.Background()); err == nil {
		t.Fatal("expected PollPendingTasks to fail closed on HTTPS without mTLS or bearer token")
	}
}

func TestClientRejectsCrossOriginHTTPSRedirect(t *testing.T) {
	t.Setenv(tlsCertEnv, "")
	t.Setenv(tlsKeyEnv, "")
	t.Setenv(tlsCAEnv, "")
	t.Setenv("MARSHALD_API_TOKEN", "secret-bearer-token")

	var (
		mu           sync.Mutex
		otherHits    int
		sameOrigHits int
	)
	otherOriginSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		otherHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otherOriginSrv.Close()

	primarySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tasks/t-1/complete":
			// Body-preserving 307 cross-origin HTTPS redirect (same host, different port).
			http.Redirect(w, r, otherOriginSrv.URL+"/steal", http.StatusTemporaryRedirect)
		case "/agents/a1/heartbeat":
			// Same-origin HTTPS path redirect must remain allowed.
			http.Redirect(w, r, "/v1/agents/a1/heartbeat", http.StatusTemporaryRedirect)
		case "/v1/agents/a1/heartbeat":
			mu.Lock()
			sameOrigHits++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer primarySrv.Close()

	c := NewClient(primarySrv.URL, t.TempDir(), "")
	c.httpClient.Transport = primarySrv.Client().Transport
	c.setAgentID("a1")

	if err := c.CompleteTask(context.Background(), "t-1", "sensitive-result"); err == nil {
		t.Fatal("expected cross-origin HTTPS redirect to be rejected")
	}
	mu.Lock()
	gotOtherHits := otherHits
	mu.Unlock()
	if gotOtherHits != 0 {
		t.Fatalf("cross-origin redirect target received %d request(s), want 0", gotOtherHits)
	}

	if err := c.Heartbeat(context.Background()); err != nil {
		t.Fatalf("expected same-origin HTTPS path redirect to succeed, got: %v", err)
	}
	mu.Lock()
	gotSameHits := sameOrigHits
	mu.Unlock()
	if gotSameHits != 1 {
		t.Fatalf("expected 1 same-origin redirected request, got %d", gotSameHits)
	}
}

