# Proxy Evasion

Burrow supports routing agent traffic through HTTP/HTTPS proxies, including NTLM-authenticated proxies common in Active Directory environments.

## HTTP/HTTPS Proxy

Use `--proxy-url` with the `ws` or `http` transport to route the agent's outbound connection through a corporate proxy:

```bash
burrow agent -c 10.0.0.1:443 -t ws --fp AB:CD:EF:01 --proxy-url http://proxy.corp:8080
```

This configures HTTP `CONNECT` on the transport to tunnel the session through the proxy.

## NTLM Authentication

For proxies requiring NTLMv2 authentication:

```bash
burrow agent -c 10.0.0.1:443 -t ws --fp AB:CD:EF:01 \
  --proxy-url http://proxy.corp:8080 \
  --proxy-user "DOMAIN\user" \
  --proxy-pass "s3cret" \
  --proxy-ntlm
```

NTLM proxy auth performs a three-way handshake over HTTP CONNECT:

1. **Negotiate** — Agent sends NTLM Type 1 message with domain info
2. **Challenge** — Proxy responds with Type 2 challenge
3. **Auth** — Agent responds with Type 3 auth (NTLMv2 with MD4 hash)

The username format `DOMAIN\user` extracts the domain portion for the NTLM Negotiate message. If no backslash is present, the domain field is empty.

## Supported Transports

NTLM proxy auth works with both **HTTP** and **WebSocket** transports:

```bash
# HTTP transport through NTLM proxy
burrow agent -c 10.0.0.1:443 -t http \
  --proxy-url http://proxy.corp:8080 \
  --proxy-user "DOMAIN\user" --proxy-pass "s3cret" --proxy-ntlm

# WebSocket transport through NTLM proxy
burrow agent -c 10.0.0.1:443 -t ws \
  --proxy-url http://proxy.corp:8080 \
  --proxy-user "DOMAIN\user" --proxy-pass "s3cret" --proxy-ntlm
```

## Webshell / HTTP Tunnel

The HTTP tunnel (`burrow tunnel server` / `burrow tunnel client`) is a separate pivoting method for when the agent cannot connect outbound but you can reach a web port on the target. See [Pivoting Methods](Pivoting-Methods.md) for the full setup.

When using the tunnel, both server and client must use the same mode:

```bash
# Default (pivotnacci-style): AES-256-GCM encrypted, commands in cookies,
# HTML-wrapped responses — no detectable query strings. --key is required.
burrow tunnel server -l 0.0.0.0:8080 -k s3cret
burrow tunnel client -c http://target:8080/b -k s3cret -l 127.0.0.1:1080

# Legacy mode (--basic / -B): XOR encoding, ?cmd= query params, X-Token auth.
burrow tunnel server -l 0.0.0.0:8080 -k s3cret --basic
burrow tunnel client -c http://target:8080/b -k s3cret --basic -l 127.0.0.1:1080
```

The default (secure) mode is the pivotnacci-style protocol: AES-256-GCM, commands embedded in encrypted cookies, responses wrapped in HTML, always returns 200 OK. This mode requires `--key` / `-k`. The `--basic` / `-B` flag switches to the legacy neo-reGeorg-style protocol (XOR, query params).

## WebSocket Transport and Backpressure

When the WebSocket transport accept backlog is full (64 queued connections), new incoming connections are dropped immediately rather than held. The agent detects the clean drop and retries with exponential backoff. This prevents silent connection loss.

## Transport Profiles

Customize HTTP paths, `Host` headers, TLS SNI, metadata headers, and polling jitter:

- **Server (`ws`, `http`):** `--http-path /api/v1/stream` (`http_path` in `server.yaml`)
- **Agent (`ws`, `http`, `grpc`, `doh`, `dns`):**
  - `--http-path` (`http_path`)
  - `--host-header` (`host_header`)
  - `--sni` (`sni`)
  - `--header "Key: Value"` (`headers` map, repeatable)
  - `--poll-jitter 0-100` (`poll_jitter`)

## Config File

```yaml
# agent.yaml
connect: "10.0.0.1:443"
transport: "ws"
fp: "AB:CD:EF:01"
http_path: "/api/v1/stream"
host_header: "cdn.example.com"
sni: "cdn.example.com"
proxy_url: "http://proxy.corp:8080"
proxy_user: "DOMAIN\\user"
proxy_pass: "s3cret"
proxy_ntlm: true
```

## Limitations

- `--proxy-url` (both standard HTTP `CONNECT` and `--proxy-ntlm`) is supported on `ws` and `http` transports (`raw`, `dns`, `doh`, `icmp`, `grpc`, and `quic` do not implement HTTP proxy dialing)
