# Auto-Bind

Auto-bind automatically starts services (SOCKS5, TUN, reverse SOCKS5) when an agent connects, eliminating manual setup after each connection.

## Configuration

Auto-bind is configured in the server YAML config file:

```yaml
# server.yaml
listen: "0.0.0.0:11601"
transport: "raw"
tui: true

auto_bind:
  # Start SOCKS5 on 127.0.0.1:1080 for ANY agent
  - action: "socks5"
    listen: "127.0.0.1:1080"

  # Start TUN for agents using WebSocket transport
  - transport: "ws"
    action: "tun"
    routes_from_agent: true

  # Start reverse SOCKS5 for raw transport agents
  - transport: "raw"
    action: "rsocks5"
    listen: "0.0.0.0:1080"
    username: "operator"
    password: "strong-password"
```

## Rules

Each auto-bind rule has these fields:

| Field | Required | Description |
|-------|----------|-------------|
| `action` | Yes | Service to start: `socks5`, `tun`, or `rsocks5` |
| `transport` | No | Only apply to agents using this transport (`raw`, `ws`, `dns`, `icmp`, `http`, `grpc`, `quic`, `relay`). Empty = all transports |
| `listen` | No | Listen address for SOCKS5/rsocks5. Both default to `127.0.0.1:1080` |
| `username` | No | SOCKS5 username; required with `password` for a non-loopback `rsocks5` listener |
| `password` | No | SOCKS5 password; required with `username` for a non-loopback `rsocks5` listener |
| `routes_from_agent` | No | For `tun` action: auto-add the agent's IP addresses as routes |

## How It Works

When an agent connects, the server checks each auto-bind rule:

1. If the rule has a `transport` filter, it only matches agents using that transport
2. For `socks5`: starts a SOCKS5 proxy on the specified listen address
3. For `tun`: starts a TUN interface; if `routes_from_agent` is true, adds the agent's IPs as /32 routes
4. For `rsocks5`: sends a reverse SOCKS5 start command to the agent

The server applies rules with a 500ms delay after session establishment to ensure the session control channel is ready.

## CLI Flag

Auto-bind is configured via config file only. Pass the config file with `--config`:

```bash
burrow server --config server.yaml
```

## Example Scenarios

### Always-On SOCKS5

```yaml
auto_bind:
  - action: "socks5"
    listen: "127.0.0.1:1080"
```

Every agent connection automatically starts a SOCKS5 proxy on port 1080.

### TUN with Auto-Routes for WS Agents

```yaml
auto_bind:
  - transport: "ws"
    action: "tun"
    routes_from_agent: true
```

WebSocket agents automatically get TUN started and their IPs added as routes.

### Multi-Strategy Setup

```yaml
auto_bind:
  - action: "socks5"
    listen: "127.0.0.1:1080"
  - transport: "raw"
    action: "tun"
    routes_from_agent: true
  - transport: "ws"
    action: "rsocks5"
    listen: "0.0.0.0:9050"
    username: "operator"
    password: "strong-password"
```

All agents get SOCKS5. Raw agents get TUN with auto-routes. WebSocket agents get reverse SOCKS5.
