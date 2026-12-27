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
		mu              sync.Mutex
		registered      bool
		registerCalls   int
		heartbeatCalls  int
		tasks           = map[string]*Task{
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
	var handled int
	var handledMu sync.Mutex
	go func() {
		doneCh <- client.RunWorker(workerCtx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			defer func() {
				handledMu.Lock()
				handled++
				if handled >= 2 {
					// Cancel shortly after both tasks are processed.
					go func() {
						time.Sleep(25 * time.Millisecond)
						cancel()
					}()
				}
				handledMu.Unlock()
			}()
			if task.TaskID == "task-3" {
				return "", errors.New("boom")
			}
			return "worker-done:" + task.TaskID, nil
		})
	}()

	select {
	case err := <-doneCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunWorker returned %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		cancel()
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
