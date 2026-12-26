package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type AutoBindRule struct {
	Transport      string `yaml:"transport"`
	Action         string `yaml:"action"`
	Listen         string `yaml:"listen"`
	Username       string `yaml:"username"`
	Password       string `yaml:"password"`
	RoutesFromAgent bool  `yaml:"routes_from_agent"`
}

type ServerConfig struct {
	Listen          string         `yaml:"listen"`
	Transport       string         `yaml:"transport"`
	NoTLS           bool           `yaml:"no_tls"`
	Cert            string         `yaml:"cert"`
	Key             string         `yaml:"key"`
	TUI             bool           `yaml:"tui"`
	WebUI           string         `yaml:"webui"`
	MCPAPI          bool           `yaml:"mcp_api"`
	APIToken        string         `yaml:"api_token"`
	LogFile         string         `yaml:"log_file"`
	AutoBind  []AutoBindRule `yaml:"auto_bind"`
	Daemon        bool           `yaml:"daemon"`
	MTLS          bool           `yaml:"mtls"`
	HTTPPath      string         `yaml:"http_path"`      // Custom URL path/prefix for ws/http listeners
	OperatorsFile string         `yaml:"operators_file"` // Optional YAML file defining multi-operator RBAC accounts
}

type AgentConfig struct {
	Connect       string            `yaml:"connect"`
	Transport     string            `yaml:"transport"`
	Fingerprint   string            `yaml:"fp"`
	NoTLS         bool              `yaml:"no_tls"`
	ClientCert    string            `yaml:"client_cert"`     // PEM client certificate for mTLS
	ClientKey     string            `yaml:"client_key"`      // PEM client private key for mTLS
	CACert        string            `yaml:"ca_cert"`         // PEM CA certificate for verifying server
	MaxRetries    int               `yaml:"max_retries"`
	Beacon        string            `yaml:"beacon"`
	KillDate      string            `yaml:"kill_date"`
	Schedule      string            `yaml:"schedule"`
	ProxyURL      string            `yaml:"proxy_url"`
	ProxyUser     string            `yaml:"proxy_user"`
	ProxyPass     string            `yaml:"proxy_pass"`
	ProxyNTLM     bool              `yaml:"proxy_ntlm"`
	Stdio         bool              `yaml:"stdio"`
	UpgradePubKey string            `yaml:"upgrade_pub_key"` // PEM-encoded Ed25519 public key for upgrade pinning
	AuthToken     string            `yaml:"auth_token"`      // Token for non-TLS challenge-response authentication
	HostHeader    string            `yaml:"host_header"`     // Custom HTTP Host header / gRPC authority
	SNI           string            `yaml:"sni"`             // Custom TLS ServerName (SNI)
	HTTPPath      string            `yaml:"http_path"`       // Custom URL path/prefix for ws/http
	Headers       map[string]string `yaml:"headers"`         // Custom HTTP headers / gRPC metadata
	PollJitter    int               `yaml:"poll_jitter"`     // Polling interval jitter percentage (0-100)
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := validateServerConfig(&cfg); err != nil {
		return nil, fmt.Errorf("validate config %s: %w", path, err)
	}
	return &cfg, nil
}

func LoadAgentConfig(path string) (*AgentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg AgentConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := validateAgentConfig(&cfg); err != nil {
		return nil, fmt.Errorf("validate config %s: %w", path, err)
	}
	return &cfg, nil
}

func validateServerConfig(cfg *ServerConfig) error {
	if cfg.Transport != "" {
		valid := map[string]bool{"raw": true, "ws": true, "dns": true, "icmp": true, "http": true, "grpc": true, "quic": true}
		if !valid[cfg.Transport] {
			return fmt.Errorf("invalid transport %q: must be one of raw, ws, dns, icmp, http, grpc, quic", cfg.Transport)
		}
	}
	return nil
}

func validateAgentConfig(cfg *AgentConfig) error {
	if cfg.Transport != "" {
		valid := map[string]bool{"raw": true, "ws": true, "dns": true, "doh": true, "icmp": true, "http": true, "grpc": true, "quic": true, "stdio": true}
		for _, part := range strings.Split(cfg.Transport, ",") {
			t := strings.TrimSpace(part)
			if t == "" || !valid[t] {
				return fmt.Errorf("invalid transport %q: must be one of raw, ws, dns, doh, icmp, http, grpc, quic, stdio", t)
			}
		}
	}
	if cfg.MaxRetries < 0 {
		return fmt.Errorf("max_retries must be >= 0, got %d", cfg.MaxRetries)
	}
	if cfg.PollJitter < 0 || cfg.PollJitter > 100 {
		return fmt.Errorf("poll_jitter must be between 0 and 100, got %d", cfg.PollJitter)
	}
	if cfg.Beacon != "" {
		if _, err := time.ParseDuration(cfg.Beacon); err != nil {
			return fmt.Errorf("invalid beacon duration %q: %w", cfg.Beacon, err)
		}
	}
	if cfg.KillDate != "" {
		if _, err := time.Parse(time.RFC3339, cfg.KillDate); err != nil {
			return fmt.Errorf("invalid kill_date %q: must be RFC3339, e.g. 2026-04-15T18:00:00Z", cfg.KillDate)
		}
	}
	return nil
}

func ApplyServerDefaults(cfg *ServerConfig) {
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:11601"
	}
	if cfg.Transport == "" {
		cfg.Transport = "raw"
	}
}

func ApplyAgentDefaults(cfg *AgentConfig) {
	if cfg.Transport == "" {
		cfg.Transport = "raw"
	}
}

type ServerOverrides struct {
	Listen    *string
	Transport *string
	NoTLS     *bool
	Cert      *string
	Key       *string
	TUI       *bool
	WebUI     *string
	MCPAPI    *bool
	APIToken  *string
	LogFile   *string
	Daemon        *bool
	MTLS          *bool
	HTTPPath      *string
	OperatorsFile *string
}

func (o *ServerOverrides) Merge(cfg *ServerConfig) {
	if o.Listen != nil {
		cfg.Listen = *o.Listen
	}
	if o.Transport != nil {
		cfg.Transport = *o.Transport
	}
	if o.NoTLS != nil {
		cfg.NoTLS = *o.NoTLS
	}
	if o.Cert != nil {
		cfg.Cert = *o.Cert
	}
	if o.Key != nil {
		cfg.Key = *o.Key
	}
	if o.TUI != nil {
		cfg.TUI = *o.TUI
	}
	if o.WebUI != nil {
		cfg.WebUI = *o.WebUI
	}
	if o.MCPAPI != nil {
		cfg.MCPAPI = *o.MCPAPI
	}
	if o.APIToken != nil {
		cfg.APIToken = *o.APIToken
	}
	if o.LogFile != nil {
		cfg.LogFile = *o.LogFile
	}
	if o.Daemon != nil {
		cfg.Daemon = *o.Daemon
	}
	if o.MTLS != nil {
		cfg.MTLS = *o.MTLS
	}
	if o.HTTPPath != nil {
		cfg.HTTPPath = *o.HTTPPath
	}
	if o.OperatorsFile != nil {
		cfg.OperatorsFile = *o.OperatorsFile
	}
}

type AgentOverrides struct {
	Connect       *string
	Transport     *string
	Fingerprint   *string
	NoTLS         *bool
	ClientCert    *string
	ClientKey     *string
	CACert        *string
	MaxRetries    *int
	Beacon        *string
	KillDate      *string
	Schedule      *string
	ProxyURL      *string
	ProxyUser     *string
	ProxyPass     *string
	ProxyNTLM     *bool
	Stdio         *bool
	UpgradePubKey *string
	AuthToken     *string
	HostHeader    *string
	SNI           *string
	HTTPPath      *string
	Headers       map[string]string
	PollJitter    *int
}

func (o *AgentOverrides) Merge(cfg *AgentConfig) {
	if o.Connect != nil {
		cfg.Connect = *o.Connect
	}
	if o.Transport != nil {
		cfg.Transport = *o.Transport
	}
	if o.Fingerprint != nil {
		cfg.Fingerprint = *o.Fingerprint
	}
	if o.NoTLS != nil {
		cfg.NoTLS = *o.NoTLS
	}
	if o.ClientCert != nil {
		cfg.ClientCert = *o.ClientCert
	}
	if o.ClientKey != nil {
		cfg.ClientKey = *o.ClientKey
	}
	if o.CACert != nil {
		cfg.CACert = *o.CACert
	}
	if o.MaxRetries != nil {
		cfg.MaxRetries = *o.MaxRetries
	}
	if o.Beacon != nil {
		cfg.Beacon = *o.Beacon
	}
	if o.KillDate != nil {
		cfg.KillDate = *o.KillDate
	}
	if o.Schedule != nil {
		cfg.Schedule = *o.Schedule
	}
	if o.ProxyURL != nil {
		cfg.ProxyURL = *o.ProxyURL
	}
	if o.ProxyUser != nil {
		cfg.ProxyUser = *o.ProxyUser
	}
	if o.ProxyPass != nil {
		cfg.ProxyPass = *o.ProxyPass
	}
	if o.ProxyNTLM != nil {
		cfg.ProxyNTLM = *o.ProxyNTLM
	}
	if o.Stdio != nil {
		cfg.Stdio = *o.Stdio
	}
	if o.UpgradePubKey != nil {
		cfg.UpgradePubKey = *o.UpgradePubKey
	}
	if o.AuthToken != nil {
		cfg.AuthToken = *o.AuthToken
	}
	if o.HostHeader != nil {
		cfg.HostHeader = *o.HostHeader
	}
	if o.SNI != nil {
		cfg.SNI = *o.SNI
	}
	if o.HTTPPath != nil {
		cfg.HTTPPath = *o.HTTPPath
	}
	if len(o.Headers) > 0 {
		if cfg.Headers == nil {
			cfg.Headers = make(map[string]string, len(o.Headers))
		}
		for k, v := range o.Headers {
			cfg.Headers[k] = v
		}
	}
	if o.PollJitter != nil {
		cfg.PollJitter = *o.PollJitter
	}
}
