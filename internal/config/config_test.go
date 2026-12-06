package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadServerConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")

	content := []byte(`
listen: "0.0.0.0:443"
transport: "ws"
no_tls: true
tui: true
webui: "0.0.0.0:9099"
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadServerConfig(path)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if cfg.Listen != "0.0.0.0:443" {
		t.Errorf("Listen = %q, want %q", cfg.Listen, "0.0.0.0:443")
	}
	if cfg.Transport != "ws" {
		t.Errorf("Transport = %q, want %q", cfg.Transport, "ws")
	}
	if !cfg.NoTLS {
		t.Error("NoTLS = false, want true")
	}
	if !cfg.TUI {
		t.Error("TUI = false, want true")
	}
	if cfg.WebUI != "0.0.0.0:9099" {
		t.Errorf("WebUI = %q, want %q", cfg.WebUI, "0.0.0.0:9099")
	}
}

func TestLoadAgentConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")

	content := []byte(`
connect: "10.0.0.1:11601"
transport: "dns"
fp: "AB:CD:EF:01:23:45"
max_retries: 5
beacon: "30s"
kill_date: "2026-12-31T23:59:59Z"
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadAgentConfig(path)
	if err != nil {
		t.Fatalf("LoadAgentConfig: %v", err)
	}
	if cfg.Connect != "10.0.0.1:11601" {
		t.Errorf("Connect = %q, want %q", cfg.Connect, "10.0.0.1:11601")
	}
	if cfg.Transport != "dns" {
		t.Errorf("Transport = %q, want %q", cfg.Transport, "dns")
	}
	if cfg.Fingerprint != "AB:CD:EF:01:23:45" {
		t.Errorf("Fingerprint = %q, want %q", cfg.Fingerprint, "AB:CD:EF:01:23:45")
	}
	if cfg.MaxRetries != 5 {
		t.Errorf("MaxRetries = %d, want %d", cfg.MaxRetries, 5)
	}
	if cfg.Beacon != "30s" {
		t.Errorf("Beacon = %q, want %q", cfg.Beacon, "30s")
	}
	if cfg.KillDate != "2026-12-31T23:59:59Z" {
		t.Errorf("KillDate = %q, want %q", cfg.KillDate, "2026-12-31T23:59:59Z")
	}
}

func TestLoadServerConfigInvalidTransport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")

	content := []byte(`transport: "ftp"`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadServerConfig(path)
	if err == nil {
		t.Fatal("expected error for invalid transport")
	}
}

func TestLoadAgentConfigInvalidBeacon(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")

	content := []byte(`
connect: "10.0.0.1:11601"
beacon: "notaduration"
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadAgentConfig(path)
	if err == nil {
		t.Fatal("expected error for invalid beacon duration")
	}
}

func TestLoadAgentConfigInvalidKillDate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")

	content := []byte(`
connect: "10.0.0.1:11601"
kill_date: "not-a-date"
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadAgentConfig(path)
	if err == nil {
		t.Fatal("expected error for invalid kill_date")
	}
}

func TestLoadConfigFileNotFound(t *testing.T) {
	_, err := LoadServerConfig("/nonexistent/path.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestApplyServerDefaults(t *testing.T) {
	cfg := &ServerConfig{}
	ApplyServerDefaults(cfg)
	if cfg.Listen != "0.0.0.0:11601" {
		t.Errorf("Listen default = %q, want %q", cfg.Listen, "0.0.0.0:11601")
	}
	if cfg.Transport != "raw" {
		t.Errorf("Transport default = %q, want %q", cfg.Transport, "raw")
	}
}

func TestApplyAgentDefaults(t *testing.T) {
	cfg := &AgentConfig{}
	ApplyAgentDefaults(cfg)
	if cfg.Transport != "raw" {
		t.Errorf("Transport default = %q, want %q", cfg.Transport, "raw")
	}
}

func TestServerOverridesMerge(t *testing.T) {
	cfg := &ServerConfig{Listen: "0.0.0.0:11601", Transport: "raw"}
	listen := "0.0.0.0:443"
	overrides := ServerOverrides{Listen: &listen}
	overrides.Merge(cfg)
	if cfg.Listen != "0.0.0.0:443" {
		t.Errorf("Listen = %q, want %q", cfg.Listen, "0.0.0.0:443")
	}
	if cfg.Transport != "raw" {
		t.Errorf("Transport should remain %q, got %q", "raw", cfg.Transport)
	}
}

func TestAgentOverridesMerge(t *testing.T) {
	cfg := &AgentConfig{Connect: "10.0.0.1:11601", Transport: "raw"}
	connect := "192.168.1.1:443"
	overrides := AgentOverrides{Connect: &connect}
	overrides.Merge(cfg)
	if cfg.Connect != "192.168.1.1:443" {
		t.Errorf("Connect = %q, want %q", cfg.Connect, "192.168.1.1:443")
	}
	if cfg.Transport != "raw" {
		t.Errorf("Transport should remain %q, got %q", "raw", cfg.Transport)
	}
}

func TestLoadAgentConfigNegativeRetries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")

	content := []byte(`
connect: "10.0.0.1:11601"
max_retries: -1
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadAgentConfig(path)
	if err == nil {
		t.Fatal("expected error for negative max_retries")
	}
}

func TestEmptyConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.yaml")

	content := []byte("")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadServerConfig(path)
	if err != nil {
		t.Fatalf("LoadServerConfig on empty file: %v", err)
	}
	ApplyServerDefaults(cfg)
	if cfg.Listen != "0.0.0.0:11601" {
		t.Errorf("Empty file + defaults: Listen = %q, want %q", cfg.Listen, "0.0.0.0:11601")
	}
}

func TestLoadMTLSAndClientCertConfig(t *testing.T) {
	dir := t.TempDir()
	srvPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(srvPath, []byte("mtls: true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	scfg, err := LoadServerConfig(srvPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if !scfg.MTLS {
		t.Error("MTLS = false, want true")
	}
	mtlsFalse := false
	(&ServerOverrides{MTLS: &mtlsFalse}).Merge(scfg)
	if scfg.MTLS {
		t.Error("MTLS override failed: got true, want false")
	}

	agPath := filepath.Join(dir, "agent.yaml")
	agYAML := []byte(`
connect: "127.0.0.1:11601"
client_cert: "/tmp/client.pem"
client_key: "/tmp/client-key.pem"
ca_cert: "/tmp/ca.pem"
`)
	if err := os.WriteFile(agPath, agYAML, 0644); err != nil {
		t.Fatal(err)
	}
	acfg, err := LoadAgentConfig(agPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig: %v", err)
	}
	if acfg.ClientCert != "/tmp/client.pem" || acfg.ClientKey != "/tmp/client-key.pem" || acfg.CACert != "/tmp/ca.pem" {
		t.Errorf("unexpected agent mTLS fields: %+v", acfg)
	}
	newCA := "/tmp/other-ca.pem"
	(&AgentOverrides{CACert: &newCA}).Merge(acfg)
	if acfg.CACert != newCA {
		t.Errorf("CACert override = %q, want %q", acfg.CACert, newCA)
	}
}

func TestLoadProfileConfig(t *testing.T) {
	dir := t.TempDir()
	srvPath := filepath.Join(dir, "srv.yaml")
	if err := os.WriteFile(srvPath, []byte("http_path: \"/api/v1/stream\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	scfg, err := LoadServerConfig(srvPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if scfg.HTTPPath != "/api/v1/stream" {
		t.Errorf("HTTPPath = %q, want /api/v1/stream", scfg.HTTPPath)
	}

	agPath := filepath.Join(dir, "ag.yaml")
	agYAML := []byte(`
connect: "127.0.0.1:443"
transport: "ws"
host_header: "app.example.com"
sni: "edge.example.com"
http_path: "/api/v1/stream"
poll_jitter: 25
headers:
  X-Trace: "abc"
`)
	if err := os.WriteFile(agPath, agYAML, 0644); err != nil {
		t.Fatal(err)
	}
	acfg, err := LoadAgentConfig(agPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig: %v", err)
	}
	if acfg.HostHeader != "app.example.com" || acfg.SNI != "edge.example.com" || acfg.HTTPPath != "/api/v1/stream" || acfg.PollJitter != 25 || acfg.Headers["X-Trace"] != "abc" {
		t.Errorf("unexpected profile config: %+v", acfg)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("poll_jitter: 150\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentConfig(badPath); err == nil {
		t.Fatal("expected error for poll_jitter > 100")
	}
}