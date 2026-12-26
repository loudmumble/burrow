package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
)

// TestSmoke_WebUI_TLS starts the server with TLS and verifies the WebUI
// is accessible using standard TLS (ECDSA/RSA — not just Ed25519).
// This catches the exact bug where Ed25519 certs broke all browsers.
func TestSmoke_WebUI_TLS(t *testing.T) {
	binary := buildBinary(t)
	port := freePort(t)
	webuiPort := freePort(t)

	const testToken = "smoke-test-token-12345"
	cmd := exec.Command(binary, "server",
		"-l", fmt.Sprintf("127.0.0.1:%d", port),
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
	)
	cmd.Stdout = os.Stderr // show server output on test failure
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer cmd.Process.Kill()

	waitForPort(t, webuiPort, 5*time.Second)

	// Use a standard TLS client — this is what browsers do.
	// Ed25519-only certs will fail here just like they fail in Firefox/Chrome.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				// Restrict to cipher suites browsers actually support.
				// Ed25519 certs won't negotiate because browsers don't
				// have cipher suites for Ed25519 signature algorithms.
				MaxVersion: tls.VersionTLS13,
			},
		},
	}

	// Test 1: WebUI HTML loads
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/", webuiPort))
	if err != nil {
		t.Fatalf("WebUI GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("WebUI GET / status=%d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "BURROW") {
		t.Fatal("WebUI HTML missing 'BURROW' — page didn't load")
	}

	// Test 2a: Unauthenticated API request is rejected with 401
	resp, err = client.Get(fmt.Sprintf("https://127.0.0.1:%d/api/sessions", webuiPort))
	if err != nil {
		t.Fatalf("API unauth GET /api/sessions: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("Unauthenticated API GET /api/sessions status=%d, want 401", resp.StatusCode)
	}

	// Test 2b: Authenticated API returns valid JSON
	req, _ := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d/api/sessions", webuiPort), nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("API GET /api/sessions: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("API GET /api/sessions status=%d, want 200", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "[]" && !strings.HasPrefix(strings.TrimSpace(string(body)), "[{") {
		t.Fatalf("API /api/sessions unexpected body: %s", string(body))
	}

	// Test 3: Static assets serve correctly
	for _, path := range []string{"/static/app.js", "/static/alpine.min.js", "/static/style.css"} {
		resp, err = client.Get(fmt.Sprintf("https://127.0.0.1:%d%s", webuiPort, path))
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s status=%d, want 200", path, resp.StatusCode)
		}
	}

	// Test 4: SSE endpoint connects with query token (verify it doesn't 401 or 500)
	resp, err = client.Get(fmt.Sprintf("https://127.0.0.1:%d/api/events?token=%s", webuiPort, testToken))
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET /api/events status=%d, want 200", resp.StatusCode)
	}

	// Test 5: Verify the TLS cert uses a browser-compatible algorithm
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", webuiPort), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatal("no peer certificates")
	}
	cert := state.PeerCertificates[0]
	algo := cert.SignatureAlgorithm.String()
	if strings.Contains(strings.ToLower(algo), "ed25519") {
		t.Fatalf("WebUI cert uses Ed25519 (%s) — browsers don't support this. Use ECDSA or RSA.", algo)
	}
}

// TestSmoke_WebUI_NoTLS verifies WebUI works without TLS.
func TestSmoke_WebUI_NoTLS(t *testing.T) {
	binary := buildBinary(t)
	port := freePort(t)
	webuiPort := freePort(t)

	const testToken = "smoke-notls-token-12345"
	cmd := exec.Command(binary, "server",
		"-l", fmt.Sprintf("127.0.0.1:%d", port),
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
		"--no-tls",
	)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer cmd.Process.Kill()

	waitForPort(t, webuiPort, 5*time.Second)

	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", webuiPort))
	if err != nil {
		t.Fatalf("WebUI GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "BURROW") {
		t.Fatal("WebUI HTML missing 'BURROW'")
	}
}

// TestSmoke_WebUI_DefaultFlag verifies --webui with no value works (NoOptDefVal 127.0.0.1:9099).
func TestSmoke_WebUI_DefaultFlag(t *testing.T) {
	binary := buildBinary(t)
	port := freePort(t)

	const testToken = "smoke-default-token-12345"
	cmd := exec.Command(binary, "server",
		"-l", fmt.Sprintf("127.0.0.1:%d", port),
		"--webui",
		"--api-token", testToken,
		"--no-tls",
	)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer cmd.Process.Kill()

	waitForPort(t, 9099, 5*time.Second)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://127.0.0.1:9099/")
	if err != nil {
		t.Fatalf("WebUI GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "BURROW") {
		t.Fatal("WebUI HTML missing 'BURROW'")
	}
}

// TestSmoke_AgentConnection starts a server and agent, verifies the agent
// connects (handshake + session visible via API), kills the agent, confirms
// the server detects the disconnect, then reconnects a new agent and verifies
// it appears again. This exercises the full connection lifecycle including
// TCP keepalive and yamux keepalive configuration.
func TestSmoke_AgentConnection(t *testing.T) {
	binary := buildBinary(t)
	serverPort := freePort(t)
	webuiPort := freePort(t)
	const testToken = "smoke-agent-token-12345"

	// Start server with WebUI (no TLS for simplicity).
	serverCmd := exec.Command(binary, "server",
		"-l", fmt.Sprintf("127.0.0.1:%d", serverPort),
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
		"--no-tls",
	)
	serverCmd.Stdout = os.Stderr
	serverCmd.Stderr = os.Stderr
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer serverCmd.Process.Kill()

	waitForPort(t, serverPort, 5*time.Second)
	waitForPort(t, webuiPort, 5*time.Second)

	client := &http.Client{Timeout: 5 * time.Second}
	sessionsURL := fmt.Sprintf("http://127.0.0.1:%d/api/sessions", webuiPort)

	// --- Phase 1: Agent connects ---
	agentCmd := exec.Command(binary, "agent",
		"-c", fmt.Sprintf("127.0.0.1:%d", serverPort),
		"--no-tls",
	)
	agentCmd.Stdout = os.Stderr
	agentCmd.Stderr = os.Stderr
	if err := agentCmd.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	defer agentCmd.Process.Kill()

	// Poll until the agent appears in the session list.
	sessions := waitForSessions(t, client, sessionsURL, testToken, 1, 10*time.Second)
	if !strings.Contains(sessions, `"active":true`) {
		t.Fatalf("agent session not active: %s", sessions)
	}
	t.Logf("Phase 1 PASS: agent connected")

	// --- Phase 2: Agent disconnects ---
	agentCmd.Process.Kill()
	agentCmd.Wait()

	// Wait for server to detect disconnect and remove the session.
	sessions = waitForSessions(t, client, sessionsURL, testToken, 0, 10*time.Second)
	if sessions != "[]" {
		t.Fatalf("sessions not empty after agent kill: %s", sessions)
	}
	t.Logf("Phase 2 PASS: disconnect detected")

	// --- Phase 3: Agent reconnects ---
	agentCmd2 := exec.Command(binary, "agent",
		"-c", fmt.Sprintf("127.0.0.1:%d", serverPort),
		"--no-tls",
	)
	agentCmd2.Stdout = os.Stderr
	agentCmd2.Stderr = os.Stderr
	if err := agentCmd2.Start(); err != nil {
		t.Fatalf("start agent (reconnect): %v", err)
	}
	defer agentCmd2.Process.Kill()

	sessions = waitForSessions(t, client, sessionsURL, testToken, 1, 10*time.Second)
	if !strings.Contains(sessions, `"active":true`) {
		t.Fatalf("reconnected agent not active: %s", sessions)
	}
	t.Logf("Phase 3 PASS: agent reconnected")
}

// waitForSessions polls the sessions API until the session count matches want
// or the timeout expires.
func waitForSessions(t *testing.T, client *http.Client, url, token string, want int, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		last = strings.TrimSpace(string(body))

		// Count sessions by counting opening braces for objects in the array.
		count := strings.Count(last, `"id":"`)
		if count == want {
			return last
		}
		time.Sleep(200 * time.Millisecond)
	}
	if want == 0 && last == "[]" {
		return last
	}
	t.Fatalf("wanted %d session(s) within %s, last response: %s", want, timeout, last)
	return ""
}

func buildBinary(t *testing.T) string {
	t.Helper()
	binary := "./build/burrow"
	if _, err := os.Stat(binary); err != nil {
		t.Skipf("binary not found at %s — run make build-local first", binary)
	}
	return binary
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("get free port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func waitForPort(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("port %d not ready after %s", port, timeout)
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("get free UDP port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	return port
}

// TestSmoke_DNS_E2ECrypto verifies that DNS transport sessions establish
// end-to-end ChaCha20-Poly1305 encryption by default (without --no-tls).
func TestSmoke_DNS_E2ECrypto(t *testing.T) {
	binary := buildBinary(t)
	dnsPort := freeUDPPort(t)
	webuiPort := freePort(t)
	const testToken = "smoke-dns-e2e-token-12345"

	homeDir := t.TempDir()
	serverCmd := exec.Command(binary, "server",
		"-t", "dns",
		"-l", fmt.Sprintf("127.0.0.1:%d", dnsPort),
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
	)
	serverCmd.Env = append(os.Environ(), "HOME="+homeDir)
	serverCmd.Stdout = os.Stderr
	serverCmd.Stderr = os.Stderr
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start DNS server: %v", err)
	}
	defer serverCmd.Process.Kill()

	waitForPort(t, webuiPort, 5*time.Second)

	tokenPath := filepath.Join(homeDir, ".burrow", "auth-token.bin")
	authTok, err := auth.LoadOrGenerateToken(tokenPath)
	if err != nil {
		t.Fatalf("load generated auth token: %v", err)
	}
	tokenB64 := base64.StdEncoding.EncodeToString(authTok[:])

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	sessionsURL := fmt.Sprintf("https://127.0.0.1:%d/api/sessions", webuiPort)

	// Unauthenticated DNS agent without --token must be rejected.
	var unauthStderr bytes.Buffer
	unauthAgent := exec.Command(binary, "agent",
		"-t", "dns",
		"-c", fmt.Sprintf("127.0.0.1:%d", dnsPort),
	)
	unauthAgent.Env = append(os.Environ(), "HOME="+homeDir)
	unauthAgent.Stderr = &unauthStderr
	if err := unauthAgent.Start(); err != nil {
		t.Fatalf("start unauth DNS agent: %v", err)
	}

	var observedRegistration string
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest("GET", sessionsURL, nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			trimmed := strings.TrimSpace(string(body))
			if trimmed != "[]" && strings.Contains(trimmed, `"id":"`) {
				observedRegistration = trimmed
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	_ = unauthAgent.Process.Kill()
	_ = unauthAgent.Wait()

	if observedRegistration != "" {
		t.Fatalf("unauthenticated DNS agent should not have registered, got: %s", observedRegistration)
	}
	if !strings.Contains(unauthStderr.String(), "authenticated e2e encryption requires an auth token") {
		t.Fatalf("expected unauthenticated DNS agent to attempt auth and fail, stderr=%q", unauthStderr.String())
	}

	agentCmd := exec.Command(binary, "agent",
		"-t", "dns",
		"-c", fmt.Sprintf("127.0.0.1:%d", dnsPort),
		"--token", tokenB64,
	)
	agentCmd.Env = append(os.Environ(), "HOME="+homeDir)
	agentCmd.Stdout = os.Stderr
	agentCmd.Stderr = os.Stderr
	if err := agentCmd.Start(); err != nil {
		t.Fatalf("start DNS agent: %v", err)
	}
	defer agentCmd.Process.Kill()

	sessions := waitForSessions(t, client, sessionsURL, testToken, 1, 15*time.Second)
	if !strings.Contains(sessions, `"active":true`) {
		t.Fatalf("DNS E2E encrypted agent session not active: %s", sessions)
	}
	if !strings.Contains(sessions, `"transport":"dns"`) {
		t.Fatalf("expected dns transport in session info: %s", sessions)
	}
}

// TestSmoke_StartupMTLS verifies --mtls enforcement from server startup:
// 1. --mtls with --no-tls fails loudly.
// 2. An agent without a client certificate is rejected.
// 3. An agent with a valid CA-signed --client-cert/--client-key + --fp connects.
func TestSmoke_StartupMTLS(t *testing.T) {
	binary := buildBinary(t)

	// 1. --mtls + --no-tls must exit non-zero.
	badCmd := exec.Command(binary, "server", "--mtls", "--no-tls", "-l", fmt.Sprintf("127.0.0.1:%d", freePort(t)))
	if err := badCmd.Run(); err == nil {
		t.Fatal("expected server --mtls --no-tls to fail, but it exited 0")
	}

	serverPort := freePort(t)
	webuiPort := freePort(t)
	const testToken = "smoke-mtls-token-12345"
	homeDir := t.TempDir()

	serverCmd := exec.Command(binary, "server",
		"--mtls",
		"-l", fmt.Sprintf("127.0.0.1:%d", serverPort),
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
	)
	serverCmd.Env = append(os.Environ(), "HOME="+homeDir)
	serverCmd.Stdout = os.Stderr
	serverCmd.Stderr = os.Stderr
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start mTLS server: %v", err)
	}
	defer serverCmd.Process.Kill()

	waitForPort(t, serverPort, 5*time.Second)
	waitForPort(t, webuiPort, 5*time.Second)

	certDir := filepath.Join(homeDir, ".burrow")
	srvCert, err := certgen.LoadPEM(filepath.Join(certDir, "server.pem"), filepath.Join(certDir, "server-key.pem"))
	if err != nil {
		t.Fatalf("load generated server cert: %v", err)
	}
	fp, err := certgen.FingerprintFromTLSCert(srvCert)
	if err != nil {
		t.Fatalf("compute server fingerprint: %v", err)
	}

	ca, err := certgen.LoadOrGenerateCA(filepath.Join(certDir, "ca.pem"), filepath.Join(certDir, "ca-key.pem"), 24*time.Hour)
	if err != nil {
		t.Fatalf("load generated mTLS CA: %v", err)
	}
	_, clientCertPEM, clientKeyPEM, err := certgen.SignAgentCert(ca, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign agent cert: %v", err)
	}
	clientCertPath := filepath.Join(homeDir, "client.pem")
	clientKeyPath := filepath.Join(homeDir, "client-key.pem")
	if err := certgen.SavePEM(clientCertPEM, clientKeyPEM, clientCertPath, clientKeyPath); err != nil {
		t.Fatalf("save client cert: %v", err)
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	sessionsURL := fmt.Sprintf("https://127.0.0.1:%d/api/sessions", webuiPort)

	// 2. Agent without client cert must be rejected by mTLS server.
	unauthAgent := exec.Command(binary, "agent",
		"-c", fmt.Sprintf("127.0.0.1:%d", serverPort),
		"--fp", fp,
	)
	unauthAgent.Env = append(os.Environ(), "HOME="+homeDir)
	if err := unauthAgent.Start(); err != nil {
		t.Fatalf("start unauth agent: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	_ = unauthAgent.Process.Kill()
	_ = unauthAgent.Wait()

	sessions := waitForSessions(t, client, sessionsURL, testToken, 0, 2*time.Second)
	if sessions != "[]" {
		t.Fatalf("unauthenticated agent should not have registered, got: %s", sessions)
	}

	// 3. Agent with valid CA-signed client cert + fingerprint must connect.
	authAgent := exec.Command(binary, "agent",
		"-c", fmt.Sprintf("127.0.0.1:%d", serverPort),
		"--fp", fp,
		"--client-cert", clientCertPath,
		"--client-key", clientKeyPath,
	)
	authAgent.Env = append(os.Environ(), "HOME="+homeDir)
	authAgent.Stdout = os.Stderr
	authAgent.Stderr = os.Stderr
	if err := authAgent.Start(); err != nil {
		t.Fatalf("start mTLS agent: %v", err)
	}
	defer authAgent.Process.Kill()

	sessions = waitForSessions(t, client, sessionsURL, testToken, 1, 10*time.Second)
	if !strings.Contains(sessions, `"active":true`) {
		t.Fatalf("mTLS agent session not active: %s", sessions)
	}
}

// TestSmoke_WS_CustomProfile verifies end-to-end custom HTTP path, Host header,
// SNI, and custom headers on the WebSocket transport via CLI flags.
func TestSmoke_WS_CustomProfile(t *testing.T) {
	binary := buildBinary(t)
	wsPort := freePort(t)
	webuiPort := freePort(t)
	const testToken = "smoke-ws-profile-token-12345"
	homeDir := t.TempDir()

	serverCmd := exec.Command(binary, "server",
		"-t", "ws",
		"-l", fmt.Sprintf("127.0.0.1:%d", wsPort),
		"--http-path", "/api/v1/stream",
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
	)
	serverCmd.Env = append(os.Environ(), "HOME="+homeDir)
	serverCmd.Stdout = os.Stderr
	serverCmd.Stderr = os.Stderr
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start WS server: %v", err)
	}
	defer serverCmd.Process.Kill()

	waitForPort(t, wsPort, 5*time.Second)
	waitForPort(t, webuiPort, 5*time.Second)

	agentCmd := exec.Command(binary, "agent",
		"-t", "ws",
		"-c", fmt.Sprintf("127.0.0.1:%d", wsPort),
		"--http-path", "/api/v1/stream",
		"--host-header", "edge.example.internal",
		"--sni", "edge.example.internal",
		"--header", "X-Client: burrow-phase2",
	)
	agentCmd.Env = append(os.Environ(), "HOME="+homeDir)
	agentCmd.Stdout = os.Stderr
	agentCmd.Stderr = os.Stderr
	if err := agentCmd.Start(); err != nil {
		t.Fatalf("start WS agent: %v", err)
	}
	defer agentCmd.Process.Kill()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	sessionsURL := fmt.Sprintf("https://127.0.0.1:%d/api/sessions", webuiPort)
	sessions := waitForSessions(t, client, sessionsURL, testToken, 1, 10*time.Second)
	if !strings.Contains(sessions, `"active":true`) {
		t.Fatalf("WS custom profile agent session not active: %s", sessions)
	}
	if !strings.Contains(sessions, `"transport":"ws"`) {
		t.Fatalf("expected ws transport in session info: %s", sessions)
	}
}

// TestSmoke_AgentChaining verifies true multi-hop agent-to-agent chaining:
// Server <--(TLS)-- Agent A (relay listener) <--(E2E TLS via yamux)-- Agent B.
// Confirms both sessions are active, Agent B records parent_session_id == Agent A,
// and /api/topology renders the parent-child tree.
func TestSmoke_AgentChaining(t *testing.T) {
	binary := buildBinary(t)
	serverPort := freePort(t)
	webuiPort := freePort(t)
	relayPort := freePort(t)
	const testToken = "smoke-chain-token-12345"
	homeDir := t.TempDir()

	serverCmd := exec.Command(binary, "server",
		"-l", fmt.Sprintf("127.0.0.1:%d", serverPort),
		fmt.Sprintf("--webui=127.0.0.1:%d", webuiPort),
		"--api-token", testToken,
	)
	serverCmd.Env = append(os.Environ(), "HOME="+homeDir)
	serverCmd.Stdout = os.Stderr
	serverCmd.Stderr = os.Stderr
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer serverCmd.Process.Kill()

	waitForPort(t, serverPort, 5*time.Second)
	waitForPort(t, webuiPort, 5*time.Second)

	// Start Agent A connecting directly to server.
	agentA := exec.Command(binary, "agent",
		"-c", fmt.Sprintf("127.0.0.1:%d", serverPort),
	)
	agentA.Env = append(os.Environ(), "HOME="+homeDir)
	agentA.Stdout = os.Stderr
	agentA.Stderr = os.Stderr
	if err := agentA.Start(); err != nil {
		t.Fatalf("start Agent A: %v", err)
	}
	defer agentA.Process.Kill()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	sessionsURL := fmt.Sprintf("https://127.0.0.1:%d/api/sessions", webuiPort)
	sessions := waitForSessions(t, client, sessionsURL, testToken, 1, 10*time.Second)

	// Extract Agent A's session ID.
	idx := strings.Index(sessions, `"id":"`)
	if idx < 0 {
		t.Fatalf("could not find Agent A session id in: %s", sessions)
	}
	rest := sessions[idx+len(`"id":"`):]
	end := strings.Index(rest, `"`)
	agentAID := rest[:end]

	// Open a relay listener on Agent A via the server API.
	relayBody := fmt.Sprintf(`{"direction":"relay","listen":"127.0.0.1:%d"}`, relayPort)
	req, _ := http.NewRequest("POST", fmt.Sprintf("https://127.0.0.1:%d/api/sessions/%s/tunnels", webuiPort, agentAID), strings.NewReader(relayBody))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("create relay tunnel: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("create relay tunnel status=%d body=%s", resp.StatusCode, string(respBody))
	}

	waitForPort(t, relayPort, 5*time.Second)

	// Start Agent B connecting through Agent A's relay listener.
	agentB := exec.Command(binary, "agent",
		"-c", fmt.Sprintf("127.0.0.1:%d", relayPort),
	)
	agentB.Env = append(os.Environ(), "HOME="+homeDir)
	agentB.Stdout = os.Stderr
	agentB.Stderr = os.Stderr
	if err := agentB.Start(); err != nil {
		t.Fatalf("start Agent B: %v", err)
	}
	defer agentB.Process.Kill()

	// Both Agent A and Agent B must be registered and active.
	sessions = waitForSessions(t, client, sessionsURL, testToken, 2, 10*time.Second)
	wantParent := fmt.Sprintf(`"parent_session_id":"%s"`, agentAID)
	if !strings.Contains(sessions, wantParent) {
		t.Fatalf("expected chained session with %s, got: %s", wantParent, sessions)
	}
	if !strings.Contains(sessions, `"transport":"relay"`) {
		t.Fatalf("expected relay transport on child session, got: %s", sessions)
	}

	// Verify /api/topology renders the chained parent-child tree.
	topoReq, _ := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d/api/topology", webuiPort), nil)
	topoReq.Header.Set("Authorization", "Bearer "+testToken)
	topoResp, err := client.Do(topoReq)
	if err != nil {
		t.Fatalf("GET /api/topology: %v", err)
	}
	topoBody, _ := io.ReadAll(topoResp.Body)
	topoResp.Body.Close()
	if topoResp.StatusCode != 200 {
		t.Fatalf("GET /api/topology status=%d", topoResp.StatusCode)
	}
	if !strings.Contains(string(topoBody), "(chained)") {
		t.Fatalf("expected '(chained)' in topology output, got:\n%s", string(topoBody))
	}
}
