# Architecture

## Session Lifecycle

### TLS transports (raw, ws, http, grpc, quic)

```
AGENT                                              SERVER
  │                                                  │
  │──── Transport Connect (TCP/WS/HTTP/gRPC/QUIC) ──►│
  │                                                  │
  │◄═══ TLS Handshake ══════════════════════════════►│
  │     Server presents Ed25519 self-signed cert      │
  │     Agent verifies: SHA256 fingerprint match      │
  │     [mTLS] Agent presents ECDSA P-256 client cert │
  │     [mTLS] Server verifies: signed by known CA    │
  │     → Connection dropped if cert missing/invalid  │
  │                                                  │
  │◄═══ yamux Session Established ══════════════════►│
  │     (multiplexed over single connection)          │
  │                                                  │
  │──── Control Stream ─────────────────────────────►│
  │     MsgHandshake: hostname, OS, IPs, PID          │
  │                                                  │
  │◄─── MsgHandshakeAck: session ID ────────────────│
  │                                                  │
  │     Session is now ACTIVE                         │
  │     Server can send commands on control stream    │
  │     Additional yamux streams opened as needed     │
  │                                                  │
```

### DNS / DoH / ICMP transports (HMAC challenge-response + E2E AEAD)

```
AGENT                                              SERVER
  │                                                  │
  │──── Reliable ARQ Connect (DNS / DoH / ICMP) ────►│
  │                                                  │
  │◄─── [16-byte random challenge] (when mTLS on) ───│
  │──── [32-byte HMAC-SHA256(token, challenge)] ────►│
  │     Server verifies HMAC constant-time            │
  │     (raw token is never sent on the wire)         │
  │                                                  │
  │◄═══ E2E Crypto Handshake (BC01, unless --no-tls)►│
  │     Ephemeral X25519 ECDH                         │
  │     Directional HKDF-SHA256 (c2s / s2c keys)      │
  │     ChaCha20-Poly1305 AEAD per frame              │
  │                                                  │
  │◄═══ yamux Session Established ══════════════════►│
  │     ... same control stream flow as above ...     │
  │                                                  │
```

## Multiplexing: One Connection, Many Streams

yamux (Yet Another MUltipleXer) turns one connection into many independent bidirectional streams. This is why Burrow can run SOCKS5, TUN, TAP, port forwards, agent-to-agent relays, and file transfers all over a single agent connection simultaneously.

```
Single Connection (encrypted via TLS or E2E ChaCha20-Poly1305)
┌──────────────────────────────────────────────────────┐
│                                                      │
│  Stream 0: Control ──── commands, keepalive, ping    │
│  Stream 1: TUN conn ─── per-connection (0x06)        │
│  Stream 2: SOCKS5 #1 ── proxied TCP connection       │
│  Stream 3: SOCKS5 #2 ── another proxied connection   │
│  Stream 4: TAP Data ─── Ethernet frames (L2) (0x03) │
│  Stream 5: Tunnel #1 ── port forward                 │
│  Stream 6: Relay ────── child agent chain (0x08)     │
│  ...                                                 │
│                                                      │
└──────────────────────────────────────────────────────┘
```

Each stream is independent — a stall in one doesn't block others. A slow file download won't freeze your SOCKS5 connections.

## Stream Types

When a new yamux stream is opened, the first byte identifies its purpose:

| Type Byte | Purpose | Direction |
|-----------|---------|-----------|
| `0x01` | TUN packet relay (legacy shared stream) | Agent → Server |
| `0x02` | Remote tunnel connection | Agent → Server |
| `0x03` | TAP frame relay | Agent → Server |
| `0x05` | Reverse SOCKS5 TCP connection (`0x01`/`0x00` dial-status reply) | Agent → Server |
| `0x06` | TUN per-connection stream (`StreamTUNConn`) — one yamux stream per TCP/UDP connection through the TUN interface | Server → Agent |
| `0x07` | Reverse SOCKS5 UDP relay (`StreamReverseSOCKS5UDP`) | Agent → Server |
| `0x08` | Multi-hop agent-to-agent relay (`StreamAgentRelay`) — carries child agent TLS/mTLS + yamux end-to-end to server | Agent → Server |

Server-opened proxy streams (server → agent) begin with a 1-byte subtype (`0x00` TCP, `0x01` UDP, `0x04` Scan) followed by `[2-byte addr len][addr]`; TCP and Scan streams return a 1-byte `0x01` dial-success ACK.

## Control Protocol

All commands between server and agent flow over the control stream using a length-prefixed binary protocol (1 MB max for standard control frames; up to 30 MB for `MsgUpgrade`/`MsgUpgradeAck`):

```
┌──────┬────────────┬───────────────────────────────┐
│ Type │   Length   │            Payload            │
│ 1 B  │   4 B BE   │  JSON (1 MB max; 30 MB upg.)  │
└──────┴────────────┴───────────────────────────────┘
```

Key message types:

| Code | Message | Direction | Purpose |
|------|---------|-----------|---------|
| `0x01` | Handshake | Agent → Server | Agent identifies itself (incl. `parent_session_id` if relayed) |
| `0x02` | HandshakeAck | Server → Agent | Server assigns session ID |
| `0x10` | TunnelRequest | Server → Agent | Create a `local`, `remote`, or `relay` tunnel |
| `0x20` | RouteAdd | Server → Agent | Add a network route |
| `0x40`/`0x41` | Ping/Pong | Both | Keepalive + RTT measurement |
| `0x50` | TunStart | Server → Agent | Activate TUN mode |
| `0x53` | TapStart | Server → Agent | Activate TAP mode |
| `0x60` | ExecRequest | Server → Agent | Run a command |
| `0x70`/`0x72` | FileDownload / FileUpload | Server → Agent | Download or upload a file (incl. `0x74`–`0x77` chunked upload) |
| `0x80` | Sleep | Server → Agent | Disconnect and sleep for N seconds |
| `0x81` | Die | Server → Agent | Permanently exit without reconnecting |
| `0x82` | Upgrade | Server → Agent | Push Ed25519-signed binary upgrade |
| `0x92`/`0x93` | SOCKS5Start / SOCKS5Stop | Server → Agent | Start or stop reverse SOCKS5 on agent |

## Encryption & Authentication

- **TLS / mTLS transports (`raw`, `ws`, `http`, `grpc`, `quic`):**
  - Ed25519 self-signed server certificate generated on startup (`~/.burrow/server.pem`),TLS 1.2+ (negotiating TLS 1.3).
  - Agents verify the server's SHA-256 certificate fingerprint via prefix match (`--fp AB:CD:EF:01`, 4+ bytes).
  - **mTLS:** Enable at startup with `burrow server --mtls`, or lazily upgrade running TLS listeners when generating a payload through the WebUI / `POST /api/payload/gen`. (Note: offline CLI `burrow payload gen` compiles a stager locally without contacting a running server.) Standalone `burrow agent` connects under mTLS with `--client-cert`, `--client-key`, and `--ca`.
- **Cleartext transports (`dns`, `doh`, `icmp`):**
  - Packets are framed over the shared sliding-window ARQ shim (`internal/transport/reliable`).
  - Unless `--no-tls` is set, both sides automatically perform an ephemeral **X25519 ECDH + directional HKDF-SHA256 + ChaCha20-Poly1305** E2E handshake (`BC01`, `internal/crypto/conn.go`) with per-frame sequence numbers and AAD.
  - When server mTLS/auth is active, connections are authenticated beforehand via **HMAC-SHA256 challenge-response** (`--token` on `burrow agent`) so the raw 32-byte token never crosses the wire.

See [mTLS](mTLS.md) for the full CA lifecycle, token rotation, and agent cert embedding details.

## Agent vs Stager

```
FULL AGENT                          STAGER
┌───────────────────────────┐       ┌───────────────────────────┐
│ All 9 transports          │       │ raw + ws only             │
│ TUN/TAP + SOCKS5/rSOCKS5  │       │ No TUN/TAP or SOCKS5      │
│ Local, remote, relay fwds │       │ Dynamic local port fwds   │
│ Exec + file up/download   │       │ Exec (60s) + file xfer    │
│ Ed25519-signed upgrade    │       │ Ed25519-signed upgrade    │
│ Sleep, MsgDie, schedules  │       │ Sleep, MsgDie, schedules  │
│ mTLS (--client-cert/--ca) │       │ mTLS (XOR-embedded)       │
│ ~23 MB                    │       │ ~6.5 MB                   │
└───────────────────────────┘       └───────────────────────────┘
```

The stager (`cmd/stager/`) is a compact first-stage agent for initial access. It supports `raw` and `ws` transports, dynamic `local` port forwards, command execution, file download/upload, `sleep`, permanent `MsgDie` kill, Linux process masquerading, `--self-delete`, and Ed25519-verified in-memory `upgrade` to the full agent when you later need SOCKS5, TUN/TAP, or `relay` chaining.

Generated stager binaries (`burrow payload gen` or WebUI Payload Gen) have the CA cert, agent cert, agent key, upgrade public key, and auth token XOR-encoded inside them — the stager decodes them in memory at startup with no CLI flags needed on target. See [mTLS](mTLS.md).

## Data Flow: How a Packet Reaches Its Target

**SOCKS5 flow:**
```
Your Tool ──► SOCKS5 Proxy (127.0.0.1:1080) ──► yamux stream ──► Agent
                                                                    │
                                                              net.Dial()
                                                                    │
                                                              Target:Port
```

**TUN flow (per-connection streams):**
```
Your Tool ──► Kernel Route ──► burrow0 (TUN) ──► gvisor netstack (server)
                                                           │
                                                 gvisor dials connection
                                                           │
                                              New yamux stream (0x06) per TCP/UDP conn
                                                           │
                                                         Agent
                                                           │
                                                     net.Dial()
                                                           │
                                                     Target:Port
```

Each TCP or UDP connection through the TUN interface gets its own yamux stream (type `0x06`, StreamTUNConn), opened by the server via gvisor's dial function. The agent receives each stream and dials the corresponding real connection to the target. This is different from the older single shared stream model — concurrent connections through TUN do not share a single data pipe.


**TAP flow:**
```
Your Tool ──► burrow-tap0 (TAP) ──► yamux stream ──► Agent
              Ethernet frames                          │
                                                 AF_PACKET raw socket
                                                 (promiscuous mode)
                                                       │
                                                 Physical NIC
                                                 (same L2 segment)
```

The key difference: SOCKS5 and TUN terminate connections on the agent (the agent makes a new TCP connection to the target). TAP doesn't terminate anything — it passes raw Ethernet frames, so your machine appears to be physically on the target network.
