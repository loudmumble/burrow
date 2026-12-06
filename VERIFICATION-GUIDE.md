# Burrow v4.0.2 — Comprehensive Verification Guide

> **Purpose**: Step-by-step manual verification of every Burrow feature. Each test
> requires **successful connection + valid data transfer through the pivot path** with
> measurable performance. A connection that opens but cannot transfer data is a FAILURE.

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Build & Version Verification](#2-build--version-verification)
3. [Phase 1 — Server + Agent Connection (All Transports)](#3-phase-1--server--agent-connection-all-transports)
4. [Phase 2 — SOCKS5 Proxy Through Pivot](#4-phase-2--socks5-proxy-through-pivot)
5. [Phase 3 — Port Forwarding](#5-phase-3--port-forwarding)
6. [Phase 4 — TUN Transparent Pivoting](#6-phase-4--tun-transparent-pivoting)
7. [Phase 5 — TAP Layer 2 Pivoting](#7-phase-5--tap-layer-2-pivoting)
8. [Phase 6 — HTTP Tunnel (Webshell)](#8-phase-6--http-tunnel-webshell)
9. [Phase 7 — Relay (TLS and Plaintext)](#9-phase-7--relay-tls-and-plaintext)
10. [Phase 8 — Standalone Proxy Servers](#8-phase-7--standalone-proxy-servers)
11. [Phase 9 — CLI Session Management](#9-phase-8--cli-session-management)
12. [Phase 10 — WebUI Dashboard](#10-phase-9--webui-dashboard)
13. [Phase 11 — TUI Dashboard](#11-phase-10--tui-dashboard)
14. [Phase 12 — Scan and Topology](#12-phase-11--scan-and-topology)
15. [Phase 13 — Pivot Chains](#13-phase-12--pivot-chains)
16. [Phase 14 — Agent Reconnect](#14-phase-13--agent-reconnect)
17. [Phase 15 — Kill Session + Cleanup](#15-phase-14--kill-session--cleanup)
18. [Validation Script](#16-validation-script)

---

## 1. Prerequisites

### Test Environment

You need **two machines** (physical or VM) with network connectivity:

| Machine | Role | Requirements |
|---------|------|-------------|
| **Operator** | Runs `burrow server` | Root for TUN/TAP, Kali Linux recommended |
| **Target** | Runs `burrow agent` | Any OS. Root required for TAP and ICMP; non-root = SOCKS5, port forwards, TUN only |

**Network setup for testing:**

```bash
# Operator: 10.0.0.1 (can reach Target)
# Target:   10.0.0.2 (can reach Operator)
#
# Target also has access to an INTERNAL NETWORK that Operator cannot reach directly.
# For testing, create a simple HTTP server on Target:
#   python3 -m http.server 8888 --bind 10.0.0.2
# And on an "internal" interface on Target (simulated):
#   python3 -m http.server 9999 --bind 192.168.99.2
```

### Build the Binary

```bash
cd /opt/release-candidates/burrow
git pull origin main
make build-local
```

### Validation Criteria

Every test below uses this success pattern:

| Criterion | Failure Threshold |
|-----------|-------------------|
| Connection established | FAIL if connection refused or timeout |
| Data transfer completed | FAIL if zero bytes transferred or partial |
| Data integrity verified | FAIL if checksum mismatch |
| Transfer speed acceptable | FAIL if < 100 KB/s over LAN (indicates broken path) |
| Connection stable | FAIL if connection drops during 10s sustained transfer |

---

## 2. Build & Version Verification

```bash
# Verify version string
./build/burrow --version
# EXPECTED: Output contains "4.0.2" or the git-describe version

# Verify binary exists and is statically linked
file build/burrow
# EXPECTED: "statically linked" in output

# Verify all platforms build
make build
# EXPECTED: All 5 platforms build without error

# Verify stagers build
make build-stager
# EXPECTED: stager-linux-amd64 + stager-windows-amd64.exe built

# Verify tests pass
go vet ./...
go test ./...
# EXPECTED: 0 issues, all 24+ packages pass
```

---

## 3. Phase 1 — Server + Agent Connection (All Transports)

Each transport must connect, establish a session, and transfer data through a tunnel.

### Helper: Start a test HTTP server on Target

```bash
# On Target — serve a known-size file for data verification
dd if=/dev/urandom of=/tmp/testfile bs=1K count=1024 2>/dev/null  # 1MB test file
python3 -m http.server 8888 --bind 10.0.0.2 --directory /tmp
```

### 1A. Raw TLS (Default Transport)

```bash
# Operator:
./build/burrow server -l 0.0.0.0:11601 --mcp-api --webui
# NOTE the fingerprint from server output

# Target:
./build/burrow agent -c 10.0.0.1:11601 --fp <FINGERPRINT_PREFIX>

# Verify session appears on Operator:
./build/burrow session list --webui 127.0.0.1:9099 --token <API_TOKEN>

# Create tunnel and transfer data:
./build/burrow session use <SESSION_ID> --webui 127.0.0.1:9099 --token <API_TOKEN>
burrow> tunnel add local 127.0.0.1:9999 10.0.0.2:8888

# Verify data transfer (on Operator):
curl -s http://127.0.0.1:9999/testfile -o /tmp/downloaded_testfile
md5sum /tmp/testfile /tmp/downloaded_testfile
# EXPECTED: identical checksums, file is 1048576 bytes

# Verify speed:
curl -s -o /dev/null -w "Speed: %{speed_download} bytes/sec\n" http://127.0.0.1:9999/testfile
# EXPECTED: > 100000 bytes/sec over LAN
```

### 1B. Raw No-TLS

```bash
# Operator:
./build/burrow server -l 0.0.0.0:11601 --no-tls --mcp-api --webui

# Target:
./build/burrow agent -c 10.0.0.1:11601 --no-tls

# Same tunnel + data transfer test as 1A
```

### 1C. WebSocket Transport

```bash
# Operator:
./build/burrow server -l 0.0.0.0:443 -t ws --mcp-api --webui

# Target:
./build/burrow agent -c 10.0.0.1:443 --transport ws --fp <FP>

# Same tunnel + data transfer test as 1A
```

### 1D. DNS Transport

> Requires a DNS server pointing the domain to the Operator, OR use direct IP mode.
> This test requires a configured DNS resolver. Skip if no DNS infrastructure.

```bash
# Operator:
./build/burrow server -l 0.0.0.0:53 -t dns --mcp-api --webui

# Target:
./build/burrow agent -c <DOMAIN>:53 -t dns

# DNS is slow — test with small file
curl -s http://127.0.0.1:9999/testfile -o /tmp/dns_testfile
# EXPECTED: file downloads successfully (may take longer)
# EXPECTED: md5sum matches source
```

### 1E. ICMP Transport

> Requires raw socket privileges. Run as root on both sides.

```bash
# Operator (root):
sudo ./build/burrow server -l 0.0.0.0:0 -t icmp --mcp-api --webui

# Target (root):
sudo ./build/burrow agent -c 10.0.0.1 -t icmp

# Same tunnel + small file data transfer test
# ICMP is slow — use smaller file (64K)
dd if=/dev/urandom of=/tmp/small_testfile bs=1K count=64
```

### 1F. HTTP Transport

```bash
# Operator:
./build/burrow server -l 0.0.0.0:8080 -t http --mcp-api --webui

# Target:
./build/burrow agent -c 10.0.0.1:8080 -t http

# Same tunnel + data transfer test as 1A
```

---

## 4. Phase 2 — SOCKS5 Proxy Through Pivot

### 2A. Operator-Side SOCKS5 (via `proxy socks5`)

```bash
# After establishing agent connection (Phase 1):
./build/burrow proxy socks5 --listen 127.0.0.1:1080

# In another terminal, route traffic through SOCKS5:
curl --socks5 127.0.0.1:1080 http://10.0.0.2:8888/testfile -o /tmp/socks5_testfile
md5sum /tmp/testfile /tmp/socks5_testfile
# EXPECTED: identical checksums

# Speed test:
curl --socks5 127.0.0.1:1080 -s -o /dev/null -w "Speed: %{speed_download} bytes/sec\n" http://10.0.0.2:8888/testfile
# EXPECTED: > 100000 bytes/sec

# Test SOCKS5 with authentication:
./build/burrow proxy socks5 --listen 127.0.0.1:1081 --auth operator:s3cr3t
curl --socks5 127.0.0.1:1081 --proxy-user operator:s3cr3t http://10.0.0.2:8888/testfile -o /tmp/socks5_auth_testfile
md5sum /tmp/testfile /tmp/socks5_auth_testfile
# EXPECTED: identical checksums

# Verify auth rejection:
curl --socks5 127.0.0.1:1081 http://10.0.0.2:8888/testfile 2>&1
# EXPECTED: connection refused or auth failure
```

### 2B. Agent-Routed SOCKS5 (via session use / WebUI / TUI)

```bash
# Using CLI session REPL:
./build/burrow session use <SESSION_ID> --webui 127.0.0.1:9099 --token <TOKEN>
burrow> socks5 start 127.0.0.1:1080

# In another terminal:
curl --socks5 127.0.0.1:1080 http://10.0.0.2:8888/testfile -o /tmp/agent_socks5_testfile
md5sum /tmp/testfile /tmp/agent_socks5_testfile
# EXPECTED: identical checksums

# Stop SOCKS5:
burrow> socks5 stop
# EXPECTED: "SOCKS5 proxy stopped"
```

---

## 5. Phase 3 — Port Forwarding

### 3A. Local Port Forward

```bash
# Operator:
./build/burrow session use <SESSION_ID> --webui 127.0.0.1:9099 --token <TOKEN>
burrow> tunnel add local 127.0.0.1:9999 10.0.0.2:8888

# Verify:
curl http://127.0.0.1:9999/testfile -o /tmp/local_fwd_testfile
md5sum /tmp/testfile /tmp/local_fwd_testfile
# EXPECTED: identical checksums

# Speed test:
curl -s -o /dev/null -w "Speed: %{speed_download} bytes/sec\n" http://127.0.0.1:9999/testfile
# EXPECTED: > 100000 bytes/sec

# Repeat with UDP port forward (if applicable):
burrow> tunnel add local 127.0.0.1:5353 10.0.0.2:53 udp

# Cleanup:
burrow> tunnel rm <tunnel-id>
```

### 3B. Remote Port Forward

```bash
# Operator tells the agent to listen on the target machine:
burrow> tunnel add remote 0.0.0.0:9999 127.0.0.1:8888

# From any machine that can reach the Target:
curl http://10.0.0.2:9999/testfile -o /tmp/remote_fwd_testfile
md5sum /tmp/testfile /tmp/remote_fwd_testfile
# EXPECTED: identical checksums

# Cleanup:
burrow> tunnel rm <tunnel-id>
```

### 3C. Reverse Tunnel

```bash
# On Target (or a third machine):
./build/burrow tunnel reverse --agent-addr 10.0.0.1:8443 --remote 127.0.0.1:22

# On Operator:
# Start a listener on port 8443, or use the agent's reverse tunnel
# Verify SSH connectivity through the reverse tunnel:
ssh -p 8443 user@10.0.0.2
# Or test with netcat:
nc -zv 10.0.0.2 8443
# EXPECTED: connection succeeds

# With local port:
./build/burrow tunnel reverse --agent-addr 10.0.0.1:8443 --remote 127.0.0.1:22 --local-port 2222
ssh -p 2222 user@127.0.0.1
# EXPECTED: SSH session established through pivot
```

### 3D. Standalone Local Forward (No Agent)

```bash
# Direct local forward without agent:
./build/burrow tunnel local --listen 127.0.0.1:9999 --remote 10.0.0.2:8888

curl http://127.0.0.1:9999/testfile -o /tmp/standalone_fwd
md5sum /tmp/testfile /tmp/standalone_fwd
# EXPECTED: identical checksums
```

### 3E. Standalone Remote Forward

```bash
./build/burrow tunnel remote --listen 0.0.0.0:9999 --remote 10.0.0.2:8888

# From another machine:
curl http://<OPERATOR_IP>:9999/testfile -o /tmp/remote_standalone
md5sum /tmp/testfile /tmp/remote_standalone
# EXPECTED: identical checksums
```

---

## 6. Phase 4 — TUN Transparent Pivoting

> **Requires root on Operator.** Agent does NOT need root.

```bash
# Operator (root):
sudo ./build/burrow server --tui --mcp-api --webui

# Target:
./build/burrow agent -c 10.0.0.1:11601 --fp <FP>

# In session REPL:
burrow> tun start
# EXPECTED: "[+] TUN interface tun0 started (magic IP: 240.0.0.1)"

# Add route to target's internal network:
burrow> route add 192.168.99.0/24

# Verify TUN is up:
ip addr show tun0
# EXPECTED: tun0 exists with 240.0.0.1

# Verify routing:
ip route | grep 192.168.99.0
# EXPECTED: route through tun0

# Data transfer test through TUN:
curl http://192.168.99.2:9999/testfile -o /tmp/tun_testfile
md5sum /tmp/testfile /tmp/tun_testfile
# EXPECTED: identical checksums

# Speed test through TUN:
curl -s -o /dev/null -w "Speed: %{speed_download} bytes/sec\n" http://192.168.99.2:9999/testfile
# EXPECTED: > 50000 bytes/sec (TUN has overhead)

# Sustained transfer (stability test):
dd if=/dev/urandom bs=1M count=10 2>/dev/null | ssh 192.168.99.2 "cat > /tmp/bigfile"
# Or:
curl http://192.168.99.2:9999/testfile -o /tmp/tun_sustained
# EXPECTED: No disconnection, complete file

# ICMP ping through TUN:
ping -c 3 192.168.99.2
# EXPECTED: Replies received

# DNS through TUN (if target has DNS):
dig @192.168.99.2 google.com
# or
nslookup google.com 192.168.99.2
# EXPECTED: DNS response received

# Stop TUN:
burrow> tun stop
# EXPECTED: "TUN interface stopped"
ip addr show tun0 2>&1
# EXPECTED: "Device not found" or similar (interface removed)
```

---

## 7. Phase 5 — TAP Layer 2 Pivoting

> **Requires root on Operator.**

```bash
# Operator (root):
sudo ./build/burrow server --tui --mcp-api --webui

# Target:
./build/burrow agent -c 10.0.0.1:11601 --fp <FP>

# In session REPL:
burrow> tap start 10.10.10.200/24 22,80,445
# EXPECTED: "[+] TAP interface started — 10.10.10.200/24 assigned"

# Verify TAP interface:
ip addr show | grep 10.10.10.200
# EXPECTED: TAP interface with 10.10.10.200

# Verify ARP (should be ON for TAP):
ip link show tap0 | grep ARP
# EXPECTED: NO ARP-OFF (ARP must be enabled for L2)

# Data transfer test — ping a host on the TAP subnet:
ping -c 3 10.10.10.1
# EXPECTED: Replies (if a host exists on that subnet)

# Relay ports — verify specified ports are forwarded:
# If target has SSH on port 22:
ssh -o ConnectTimeout=5 user@10.10.10.1
# EXPECTED: SSH connection through TAP relay

# Stop TAP:
burrow> tap stop
# EXPECTED: "TAP interface stopped"
ip addr show | grep 10.10.10.200
# EXPECTED: No output (IP released)
```

---

## 8. Phase 6 — HTTP Tunnel (Webshell)

### 6A. Basic Mode (XOR)

```bash
# On Target:
./build/burrow tunnel server -l 0.0.0.0:8080 -k s3cret

# On Operator:
./build/burrow tunnel client -c http://10.0.0.2:8080/b -k s3cret -l 127.0.0.1:1080

# Data transfer through SOCKS5:
curl --socks5 127.0.0.1:1080 http://10.0.0.2:8888/testfile -o /tmp/http_tunnel_basic
md5sum /tmp/testfile /tmp/http_tunnel_basic
# EXPECTED: identical checksums

# Speed test:
curl --socks5 127.0.0.1:1080 -s -o /dev/null -w "Speed: %{speed_download} bytes/sec\n" http://10.0.0.2:8888/testfile
# EXPECTED: > 50000 bytes/sec
```

### 6B. Secure Mode (AES-256-GCM)

```bash
# On Target:
./build/burrow tunnel server -l 0.0.0.0:443 -k s3cret -s

# On Operator:
./build/burrow tunnel client -c https://10.0.0.2:443/b -k s3cret -s -l 127.0.0.1:1080

# Data transfer:
curl --socks5 127.0.0.1:1080 http://192.168.99.2:9999/testfile -o /tmp/http_tunnel_secure
md5sum /tmp/testfile /tmp/http_tunnel_secure
# EXPECTED: identical checksums
```

### 6C. Webshell Generation (PHP/ASPX/JSP)

```bash
# Generate PHP webshell:
./build/burrow generate webshell --format php --key s3cret -o /tmp/tunnel.php

# Generate ASPX webshell:
./build/burrow generate webshell --format aspx --key s3cret -o /tmp/tunnel.aspx

# Generate JSP webshell:
./build/burrow generate webshell --format jsp --key s3cret -o /tmp/tunnel.jsp

# Verify generated files exist and are non-empty:
for f in /tmp/tunnel.php /tmp/tunnel.aspx /tmp/tunnel.jsp; do
  echo "$f: $(wc -c < $f) bytes"
done
# EXPECTED: Each file > 0 bytes

# Generate secure mode webshell:
./build/burrow generate webshell --format php --key s3cret -s -o /tmp/tunnel_secure.php
wc -c /tmp/tunnel_secure.php
# EXPECTED: Larger file than basic mode (includes encryption)

# If target has a web server, deploy tunnel.php and test:
# scp /tmp/tunnel.php target:/var/www/html/
# ./build/burrow tunnel client -c http://10.0.0.2/tunnel.php -k s3cret -l 127.0.0.1:1080
# curl --socks5 127.0.0.1:1080 http://192.168.99.2/testfile -o /tmp/webshell_test
# EXPECTED: successful data transfer
```

---

## 9. Phase 7 — Relay (TLS and Plaintext)

### 7A. TLS Relay (Default)

```bash
# Operator:
./build/burrow relay tcp-listen:8443 tcp-connect:10.0.0.2:8888
# EXPECTED: "[*] TLS certificate fingerprint: XX:XX:..."
# EXPECTED: "[*] Relay [TLS]: tcp-listen:8443 <-> tcp-connect:10.0.0.2:8888"

# Data transfer through relay:
curl http://127.0.0.1:8443/testfile -o /tmp/relay_tls_test
md5sum /tmp/testfile /tmp/relay_tls_test
# EXPECTED: identical checksums

# Speed test:
curl -s -o /dev/null -w "Speed: %{speed_download} bytes/sec\n" http://127.0.0.1:8443/testfile
# EXPECTED: > 100000 bytes/sec
```

### 7B. Plaintext Relay (--no-tls)

```bash
./build/burrow relay --no-tls tcp-listen:8080 tcp-connect:10.0.0.2:8888
# EXPECTED: "[*] Relay: tcp-listen:8080 <-> tcp-connect:10.0.0.2:8888"
# NOTE: No "[TLS]" marker in output

curl http://127.0.0.1:8080/testfile -o /tmp/relay_notls_test
md5sum /tmp/testfile /tmp/relay_notls_test
# EXPECTED: identical checksums
```

### 7C. Unix Socket Relay

```bash
# Start a listener on Unix socket:
./build/burrow relay --no-tls unix-listen:/tmp/relay.sock tcp-connect:10.0.0.2:8888 &

# Test with socat or nc:
echo -e "GET /testfile HTTP/1.0\r\nHost: test\r\n\r\n" | socat - UNIX-CONNECT:/tmp/relay.sock | head -5
# EXPECTED: HTTP response headers
```

### 7D. UDP Relay

```bash
# UDP relay (DNS forwarder):
./build/burrow relay udp-listen:5353 udp-connect:8.8.8.8:53 &

dig @127.0.0.1 -p 5353 google.com
# EXPECTED: DNS response received through UDP relay
```

---

## 10. Phase 8 — Standalone Proxy Servers

### 8A. SOCKS5 Proxy (Standalone)

```bash
./build/burrow proxy socks5 --listen 127.0.0.1:1080

curl --socks5 127.0.0.1:1080 http://10.0.0.2:8888/testfile -o /tmp/socks5_standalone
md5sum /tmp/testfile /tmp/socks5_standalone
# EXPECTED: identical checksums

# With auth:
./build/burrow proxy socks5 --listen 127.0.0.1:1081 --auth operator:s3cr3t
curl --socks5 127.0.0.1:1081 --proxy-user operator:s3cr3t http://10.0.0.2:8888/testfile -o /tmp/socks5_auth
md5sum /tmp/testfile /tmp/socks5_auth
# EXPECTED: identical checksums

# Verify auth rejection:
curl --socks5 127.0.0.1:1081 http://10.0.0.2:8888/testfile 2>&1
# EXPECTED: auth failure / connection closed
```

### 8B. HTTP Proxy (Standalone)

```bash
./build/burrow proxy http --listen 127.0.0.1:8080

# HTTP request:
curl -x http://127.0.0.1:8080 http://10.0.0.2:8888/testfile -o /tmp/http_proxy
md5sum /tmp/testfile /tmp/http_proxy
# EXPECTED: identical checksums

# HTTPS via CONNECT:
curl -x http://127.0.0.1:8080 https://example.com -o /dev/null -w "HTTP: %{http_code}\n"
# EXPECTED: HTTP 200

# With auth:
./build/burrow proxy http --listen 127.0.0.1:8081 --auth operator:s3cr3t
curl -x http://operator:s3cr3t@127.0.0.1:8081 http://10.0.0.2:8888/testfile -o /tmp/http_proxy_auth
md5sum /tmp/testfile /tmp/http_proxy_auth
# EXPECTED: identical checksums
```

---

## 11. Phase 9 — CLI Session Management

### 9A. Session List

```bash
# After starting server with --mcp-api and connecting an agent:
./build/burrow session list --webui 127.0.0.1:9099 --token <TOKEN>
# EXPECTED: Table showing session ID, hostname, OS, IPs, created timestamp

# JSON output:
./build/burrow session list --webui 127.0.0.1:9099 --token <TOKEN> --json
# EXPECTED: Valid JSON array with session objects

# No-TLS mode:
./build/burrow session list --no-tls --webui 127.0.0.1:9099 --token <TOKEN>
# EXPECTED: Same results over HTTP
```

### 9B. Session Info

```bash
./build/burrow session info <SESSION_ID> --webui 127.0.0.1:9099 --token <TOKEN>
# EXPECTED: Session details including hostname, OS, IPs, status, tunnels, routes
```

### 9C. Interactive Session REPL

```bash
./build/burrow session use <SESSION_ID> --webui 127.0.0.1:9099 --token <TOKEN>

# Test each command:

burrow> info
# EXPECTED: Session detail output

burrow> tunnels
# EXPECTED: Tunnel list (empty if none created)

burrow> routes
# EXPECTED: Route list (empty if none created)

burrow> tunnel add local 127.0.0.1:9999 10.0.0.2:8888
# EXPECTED: "[+] Tunnel created: <id>"

burrow> tunnels
# EXPECTED: Tunnel appears with active status

# Transfer data through the tunnel:
curl http://127.0.0.1:9999/testfile -o /tmp/repl_tunnel_test
md5sum /tmp/testfile /tmp/repl_tunnel_test
# EXPECTED: identical checksums

burrow> route add 192.168.99.0/24
# EXPECTED: "[+] Route 192.168.99.0/24 added"

burrow> routes
# EXPECTED: Route appears with active status

burrow> tun start
# EXPECTED: "[+] TUN interface tun0 started (magic IP: 240.0.0.1)" (requires root)

burrow> tun stop
# EXPECTED: "[-] TUN interface stopped"

burrow> tap start 10.10.10.200/24 22,80,445
# EXPECTED: "[+] TAP interface started — 10.10.10.200/24 assigned" (requires root)

burrow> tap stop
# EXPECTED: "[-] TAP interface stopped"

burrow> socks5 start
# EXPECTED: "[+] SOCKS5 proxy started on 127.0.0.1:1080"

# Verify SOCKS5 works:
curl --socks5 127.0.0.1:1080 http://10.0.0.2:8888/testfile -o /tmp/socks5_cli
md5sum /tmp/testfile /tmp/socks5_cli
# EXPECTED: identical checksums

burrow> socks5 stop
# EXPECTED: "[-] SOCKS5 proxy stopped"

burrow> kill
# EXPECTED: "Kill session <id>? (y/N):"
# Type 'y' to confirm
# EXPECTED: "[-] Session <id> killed"

burrow> exit
# EXPECTED: Exits REPL
```

---

## 12. Phase 10 — WebUI Dashboard

```bash
# Start server with WebUI:
./build/burrow server --webui --mcp-api

# Note the API token from server output
# Open browser to the URL shown (includes token as query param)
```

### WebUI Feature Checklist

Access `https://<server>:9099/?token=<TOKEN>` in a browser.

| Feature | Test | Expected Result |
|---------|------|-----------------|
| Session list | Observe after agent connects | Session appears with hostname, OS, transport |
| Session select | Click on a session | Detail panel shows hostname, OS, IPs, bytes, transport, agent version |
| Transport display | Look at session detail | "Transport" field shows transport name (raw, ws, etc.) |
| Agent version | Look at session detail | "Agent Version" field shows version string |
| SOCKS5 status | Look at session detail | "SOCKS5" field shows address when active, hidden when off |
| TUN start | Click ▶ START TUN | TUN status changes to ON, route prompt appears |
| TUN stop | Click ⏹ STOP TUN | TUN status changes to OFF |
| TAP start | Enter CIDR, click ▶ START TAP | TAP status changes to ON |
| TAP stop | Click ⏹ STOP TAP | TAP status changes to OFF |
| SOCKS5 start | Enter listen addr, click ▶ START SOCKS5 | SOCKS5 address appears in session detail |
| SOCKS5 stop | Click ⏹ STOP SOCKS5 | SOCKS5 address disappears |
| Kill session | Click ☠ KILL SESSION | Confirmation dialog → session removed from list |
| Add tunnel | Fill direction/listen/remote, submit | Tunnel appears in tunnel list with active status |
| Remove tunnel | Click delete on tunnel | Tunnel removed |
| Add route | Enter CIDR, submit | Route appears in route list |
| Remove route | Click delete on route | Route removed |
| Exec command | Type command, submit | Output appears in exec output panel |
| Download file | Enter path, click download | File downloads with correct filename and size |
| Upload file | Select file, enter path, submit | Success message shown |

### WebUI Data Transfer Validation

After creating a tunnel via WebUI:

```bash
curl http://127.0.0.1:<TUNNEL_LISTEN_PORT>/testfile -o /tmp/webui_tunnel_test
md5sum /tmp/testfile /tmp/webui_tunnel_test
# EXPECTED: identical checksums
```

After starting SOCKS5 via WebUI:

```bash
curl --socks5 127.0.0.1:1080 http://10.0.0.2:8888/testfile -o /tmp/webui_socks5_test
md5sum /tmp/testfile /tmp/webui_socks5_test
# EXPECTED: identical checksums
```

---

## 13. Phase 11 — TUI Dashboard

```bash
# Operator (root):
sudo ./build/burrow server --tui --webui --mcp-api
```

### TUI Feature Checklist

| Key | Feature | Test | Expected Result |
|-----|---------|------|-----------------|
| `Enter` | Session detail | Select session, press Enter | Shows tunnels, routes |
| `t` | Add tunnel | Press `t` in detail view | Tunnel form appears |
| `r` | Add route | Press `r` in detail view | Route form with CIDR input |
| `Ctrl+T` | Toggle TUN | Press Ctrl+T on a session | TUN starts/stops, status updates |
| `Ctrl+A` | Toggle TAP | Press Ctrl+A on a session | TAP prompt for CIDR and relay ports |
| `Ctrl+S` | Toggle SOCKS5 | Press Ctrl+S on a session | SOCKS5 starts/stops |
| `Ctrl+K` | Kill session | Press Ctrl+K on a session | Confirmation prompt, then session killed |
| `y` | Copy session ID | Press `y` | Session ID copied to clipboard |
| `F` | Copy fingerprint | Press `F` | Short fingerprint copied to clipboard |
| `?` | Help overlay | Press `?` | Keybinding help shown |
| `Ctrl+Q` | Quit | Press Ctrl+Q | Exits TUI |

---

## 14. Phase 12 — Scan and Topology

### 12A. Network Scan

```bash
# Quick scan:
./build/burrow scan -s 10.0.0.0/24
# EXPECTED: List of hosts with open ports

# Detailed scan with banners:
./build/burrow scan -s 10.0.0.0/24 -p 22,80,445,3389 -v
# EXPECTED: Hosts with service versions (e.g., "OpenSSH 8.9")

# Target-specific scan:
./build/burrow scan -s 10.0.0.2/32 -p 22,80,8888 -vv
# EXPECTED: Service detection for each open port
```

### 12B. Topology View

```bash
# After connecting agents and creating tunnels/routes:
./build/burrow topology --api-url 127.0.0.1:9099 --api-token <TOKEN>
# EXPECTED: Tree view showing:
#   - Server
#   - Connected agents with hostnames, IPs, OS
#   - Active tunnels with direction and status
#   - Active routes with CIDR
#   - Discovered hosts from scan results
```

---

## 15. Phase 13 — Pivot Chains

```bash
# Single hop:
./build/burrow pivot --target 192.168.1.10 --port 22 --hop 10.0.0.2:22 --local-port 2222

# Verify connectivity through pivot:
ssh -p 2222 user@127.0.0.1
# EXPECTED: SSH connection established through pivot chain

# Multi-hop:
./build/burrow pivot --target 172.16.0.5 --port 443 \
  --hop 10.0.0.2:22 \
  --hop 192.168.1.10:443 \
  --local-port 1080

# Note: Pivot chains depend on SSH/proxy infrastructure being available
# Success = connection established through all hops without timeout
```

---

## 16. Phase 14 — Agent Reconnect

```bash
# Start server and connect agent:
# Operator:
./build/burrow server -l 0.0.0.0:11601 --mcp-api --webui

# Target:
./build/burrow agent -c 10.0.0.1:11601 --fp <FP>

# Note session ID and create a tunnel:
./build/burrow session use <SESSION_ID> --webui 127.0.0.1:9099 --token <TOKEN>
burrow> tunnel add local 127.0.0.1:9999 10.0.0.2:8888

# Transfer data (baseline):
curl http://127.0.0.1:9999/testfile -o /tmp/reconnect_before
md5sum /tmp/testfile /tmp/reconnect_before
# EXPECTED: identical checksums

# Kill the agent process on Target:
# (Ctrl+C or kill the agent process)

# Wait for "session disconnected" on Operator

# Restart agent:
./build/burrow agent -c 10.0.0.1:11601 --fp <FP>

# Verify session restored:
./build/burrow session list --webui 127.0.0.1:9099 --token <TOKEN>
# EXPECTED: Same session ID (or new session with restored tunnels)

# Verify tunnel still works after reconnect:
curl http://127.0.0.1:9999/testfile -o /tmp/reconnect_after
md5sum /tmp/testfile /tmp/reconnect_after
# EXPECTED: identical checksums

# Test with max-retries:
./build/burrow agent -c 10.0.0.1:11601 --fp <FP> --max-retries 3
# Kill agent → expect 3 reconnect attempts → agent exits
```

---

## 17. Phase 15 — Kill Session + Cleanup

```bash
# Connect agent, create tunnel + route:
./build/burrow session use <SESSION_ID> --webui 127.0.0.1:9099 --token <TOKEN>
burrow> tunnel add local 127.0.0.1:9999 10.0.0.2:8888
burrow> route add 192.168.99.0/24

# Kill session via CLI:
burrow> kill
# Type 'y' at prompt
# EXPECTED: "[-] Session <id> killed"

# Verify agent process exited on Target:
# EXPECTED: Agent process no longer running

# Verify tunnels and routes are cleaned up:
# EXPECTED: No stale listeners, routes removed

# Verify TUN cleaned up (if TUN was active):
ip addr show tun0 2>&1
# EXPECTED: "Device not found"

# Kill session via API:
curl -k -X DELETE https://127.0.0.1:9099/api/sessions/<SESSION_ID> -H "Authorization: Bearer <TOKEN>"
# EXPECTED: 200 OK

# Kill session via WebUI:
# Click ☠ KILL SESSION, confirm dialog
# EXPECTED: Session removed from list
```

---

## 16. Validation Script

Run this script to perform a rapid smoke test of all major features.
It requires two machines (OPERATOR_IP and TARGET_IP) with the burrow binary
installed on both. Run it from the Operator machine.

```bash
#!/usr/bin/env bash
# burrow-smoke-test.sh — Rapid verification of core features
# Usage: ./burrow-smoke-test.sh <TARGET_IP> [API_TOKEN] [WEBUI_PORT]
# Requires: burrow binary on PATH, curl, md5sum, python3

set -euo pipefail

TARGET="${1:?Usage: $0 <TARGET_IP> [API_TOKEN] [WEBUI_PORT]}"
API_TOKEN="${2:-}"
WEBUI_PORT="${3:-9099}"
BURROW="${BURROW:-burrow}"
TESTFILE="/tmp/burrow_smoke_testfile"
LISTEN_PORT=18888
PASS=0
FAIL=0

die() { echo "[FAIL] $*"; FAIL=$((FAIL+1)); }
pass() { echo "[PASS] $*"; PASS=$((PASS+1)); }

# Generate test file (1MB)
dd if=/dev/urandom of="$TESTFILE" bs=1K count=1024 2>/dev/null
SRC_MD5=$(md5sum "$TESTFILE" | awk '{print $1}')

echo "=== Burrow Smoke Test ==="
echo "Target: $TARGET"
echo "Test file MD5: $SRC_MD5"
echo ""

# 1. Build verification
echo "--- Build Verification ---"
$BURROW --version 2>&1 | grep -q "4.0" && pass "Version contains 4.0.x" || die "Version check failed"
if command -v go &>/dev/null; then
  go vet ./... 2>&1 | grep -qv "." && pass "go vet clean" || die "go vet has issues"
fi

# 2. Relay TLS
echo "--- Relay TLS ---"
$BURROW relay tcp-listen:18888 tcp-connect:"$TARGET":8888 &
RELAY_PID=$!
sleep 2
DL_MD5=$(curl -s http://127.0.0.1:18888/testfile | md5sum | awk '{print $1}')
[ "$DL_MD5" = "$SRC_MD5" ] && pass "TLS relay data integrity" || die "TLS relay data mismatch"
kill $RELAY_PID 2>/dev/null; wait $RELAY_PID 2>/dev/null

# 3. Relay --no-tls
echo "--- Relay No-TLS ---"
$BURROW relay --no-tls tcp-listen:18889 tcp-connect:"$TARGET":8888 &
RELAY_PID=$!
sleep 2
DL_MD5=$(curl -s http://127.0.0.1:18889/testfile | md5sum | awk '{print $1}')
[ "$DL_MD5" = "$SRC_MD5" ] && pass "No-TLS relay data integrity" || die "No-TLS relay data mismatch"
kill $RELAY_PID 2>/dev/null; wait $RELAY_PID 2>/dev/null

# 4. Standalone local forward
echo "--- Local Forward ---"
$BURROW tunnel local --listen 127.0.0.1:18890 --remote "$TARGET":8888 &
FWD_PID=$!
sleep 2
DL_MD5=$(curl -s http://127.0.0.1:18890/testfile | md5sum | awk '{print $1}')
[ "$DL_MD5" = "$SRC_MD5" ] && pass "Local forward data integrity" || die "Local forward data mismatch"
kill $FWD_PID 2>/dev/null; wait $FWD_PID 2>/dev/null

# 5. SOCKS5 standalone
echo "--- SOCKS5 Standalone ---"
$BURROW proxy socks5 --listen 127.0.0.1:18891 &
SOCKS_PID=$!
sleep 2
DL_MD5=$(curl --socks5 127.0.0.1:18891 -s http://"$TARGET":8888/testfile | md5sum | awk '{print $1}')
[ "$DL_MD5" = "$SRC_MD5" ] && pass "SOCKS5 data integrity" || die "SOCKS5 data mismatch"
kill $SOCKS_PID 2>/dev/null; wait $SOCKS_PID 2>/dev/null

# 6. HTTP proxy standalone
echo "--- HTTP Proxy Standalone ---"
$BURROW proxy http --listen 127.0.0.1:18892 &
HTTP_PID=$!
sleep 2
DL_MD5=$(curl -x http://127.0.0.1:18892 -s http://"$TARGET":8888/testfile | md5sum | awk '{print $1}')
[ "$DL_MD5" = "$SRC_MD5" ] && pass "HTTP proxy data integrity" || die "HTTP proxy data mismatch"
kill $HTTP_PID 2>/dev/null; wait $HTTP_PID 2>/dev/null

# 7. Webshell generation
echo "--- Webshell Generation ---"
for fmt in php aspx jsp; do
  $BURROW generate webshell --format "$fmt" --key testkey -o "/tmp/tunnel_$fmt" 2>/dev/null
  [ -s "/tmp/tunnel_$fmt" ] && pass "Webshell generation ($fmt)" || die "Webshell generation failed ($fmt)"
  rm -f "/tmp/tunnel_$fmt"
done

# 8. Scan
echo "--- Network Scan ---"
$BURROW scan -s "$TARGET"/32 -p 8888 2>&1 | grep -q "$TARGET" && pass "Scan finds target" || die "Scan failed to find target"

echo ""
echo "=== Results: $PASS PASSED, $FAIL FAILED ==="
[ $FAIL -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"

# Cleanup
rm -f "$TESTFILE"
exit $FAIL
```

### Smoke Test Usage

```bash
# On Operator machine, with Target running `python3 -m http.server 8888`:
chmod +x burrow-smoke-test.sh
./burrow-smoke-test.sh 10.0.0.2

# With API token for server-connected tests:
./burrow-smoke-test.sh 10.0.0.2 <API_TOKEN>
```

---

## Quick Reference — Minimum Viable Verification

If you have limited time, these 5 tests cover the most critical paths:

```bash
# 1. Build
make build-local && ./build/burrow --version | grep 4.0

# 2. Server + Agent + Data Transfer
# Terminal 1:
./build/burrow server --mcp-api
# Terminal 2 (Target):
./build/burrow agent -c <OPERATOR_IP>:11601 --fp <FP>
# Terminal 3:
python3 -m http.server 8888  # On target
./build/burrow session list --token <TOKEN>
./build/burrow session use <SESSION_ID> --token <TOKEN>
burrow> tunnel add local 127.0.0.1:9999 <TARGET_IP>:8888
curl http://127.0.0.1:9999/ -o /dev/null -w "HTTP: %{http_code}\nSpeed: %{speed_download}\n"
# EXPECTED: HTTP 200, Speed > 100KB/s

# 3. Relay TLS
./build/burrow relay tcp-listen:8443 tcp-connect:<TARGET_IP>:8888 &
curl http://127.0.0.1:8443/ -o /dev/null -w "HTTP: %{http_code}\n"
# EXPECTED: HTTP 200

# 4. SOCKS5 + data integrity
./build/burrow proxy socks5 &
curl --socks5 127.0.0.1:1080 http://<TARGET_IP>:8888/ -o /dev/null -w "HTTP: %{http_code}\nSpeed: %{speed_download}\n"
# EXPECTED: HTTP 200, Speed > 100KB/s

# 5. CLI feature parity
burrow> socks5 start
curl --socks5 127.0.0.1:1080 http://<TARGET_IP>:8888/ -o /dev/null -w "HTTP: %{http_code}\n"
# EXPECTED: HTTP 200
burrow> socks5 stop
burrow> kill
# Type 'y'
```