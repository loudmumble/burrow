# Configuration

Burrow supports YAML configuration files for both server and agent commands. Use `--config <path>` to load settings from a file instead of (or in addition to) CLI flags.

**Priority:** CLI flags > config file > defaults.

```bash
burrow server --config server.yaml
burrow agent --config agent.yaml
```

## Server Configuration

```yaml
listen: "0.0.0.0:11601"     # Listen address for agent connections
transport: "raw"            # raw, ws, dns, icmp, http, grpc, quic (doh is agent-only)
no_tls: false               # Disable TLS / E2E cleartext encryption
mtls: false                 # Require mutual TLS client certificates at startup
cert: ""                    # Path to TLS certificate PEM (overrides auto-generated)
key: ""                     # Path to TLS private key PEM
http_path: ""               # Custom HTTP/WebSocket endpoint path (e.g. "/api/v1/stream")
tui: false                  # Enable interactive TUI dashboard
webui: "127.0.0.1:9099"     # Enable WebUI/REST API on this address (REST API defaults to 127.0.0.1:9099)
mcp_api: false              # Explicitly enable REST API for MCP integration
api_token: ""               # API auth token (auto-generated if empty)
operators_file: ""          # Path to multi-operator RBAC YAML/JSON file
log_file: ""                # Write server logs to file
daemon: false               # Run as background daemon (requires log_file)

auto_bind:                  # Auto-start services when an agent connects
  - action: "socks5"        # Start SOCKS5 proxy
    listen: "127.0.0.1:1080"
  - transport: "ws"         # Only for WebSocket agents
    action: "tun"           # Start TUN interface
    routes_from_agent: true # Auto-add agent IPs as routes
  - transport: "raw"        # Only for raw transport agents
    action: "rsocks5"       # Start reverse SOCKS5 on agent
    listen: "0.0.0.0:1080"
    username: "operator"    # Required with password for non-loopback reverse SOCKS5
    password: "strong-password"
```

## Agent Configuration

```yaml
connect: "10.0.0.1:11601"   # Required (except stdio): server address to connect to
transport: "raw"            # raw, ws, dns, doh, icmp, http, grpc, quic, stdio (comma-separated for fallback)
fp: ""                      # Expected server TLS fingerprint prefix (e.g. "AB:CD:EF:01")
no_tls: false               # Disable TLS / E2E cleartext encryption
client_cert: ""             # Client certificate PEM path for standalone mTLS
client_key: ""              # Client private key PEM path for standalone mTLS
ca_cert: ""                 # CA certificate PEM path (--ca) to verify server cert
auth_token: ""              # Base64 32-byte token (--token) for DNS/DoH/ICMP HMAC auth
upgrade_pub_key: ""         # Pinned Ed25519 public key (--upgrade-key) for upgrades
http_path: ""               # Custom HTTP/WebSocket/DoH path
host_header: ""             # Custom HTTP Host header / gRPC authority
sni: ""                     # Custom TLS SNI server name
headers: {}                 # Custom HTTP/gRPC metadata headers (map of key: value)
poll_jitter: 0              # Polling jitter percentage (0-100) for HTTP/DNS/DoH
max_retries: 3              # Max reconnection attempts (0 = infinite; CLI default without config is 3)
beacon: ""                  # Beacon interval (e.g. "30s", "2m"). Empty = persistent
kill_date: ""               # Self-destruct after RFC3339 timestamp
schedule: ""                # Only connect during hours (e.g. "08:00-18:00")
stdio: false                # Use stdin/stdout transport
proxy_url: ""               # HTTP/HTTPS proxy URL (ws and http transports)
proxy_user: ""              # Proxy username (DOMAIN\user for NTLM)
proxy_pass: ""              # Proxy password
proxy_ntlm: false           # Use NTLM authentication with proxy
```

## Multi-Operator RBAC (`operators_file` / `--operators-file`)

```yaml
operators:
  - name: "alice"
    role: "admin"     # Full control + lock override + operator management
    token: "replace-with-strong-random-token-1"
  - name: "bob"
    role: "operator"  # Standard operational access; respects session locks (409)
    token: "replace-with-strong-random-token-2"
  - name: "auditor"
    role: "viewer"    # Read-only access (403 Forbidden on mutating endpoints)
    token: "replace-with-strong-random-token-3"
```

## Native Go MCP Server (`burrow mcp-server`)

`burrow mcp-server` runs over stdio and talks directly to the Burrow REST API in-process using `BURROW_API_URL` (or `--api-url`, default `https://127.0.0.1:9099`) and `BURROW_API_TOKEN`. By default, only read-only visibility tools (`burrow_sessions`, `burrow_session_info`, `burrow_topology`, `burrow_scan`) are registered; pass `--allow-write` to expose `burrow_tunnels`, `burrow_routes`, and `burrow_socks5`.

## Auto-Bind Rules

Auto-bind rules are specified under `auto_bind` in the server config. Each rule has:

| Field | Required | Values | Description |
|-------|----------|--------|-------------|
| `action` | Yes | `socks5`, `tun`, `rsocks5` | Service to start |
| `transport` | No | `raw`, `ws`, `dns`, `icmp`, `http`, `grpc`, `quic`, `relay`, empty | Only match agents using this transport. Empty matches all |
| `listen` | No | `host:port` | Listen address for SOCKS5/rsocks5 |
| `username` | No | string | SOCKS5 username; required with `password` for non-loopback rsocks5 |
| `password` | No | string | SOCKS5 password; required with `username` for non-loopback rsocks5 |
| `routes_from_agent` | No | `true`, `false` | For `tun`: auto-add agent IPs as /32 routes |
