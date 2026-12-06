# Troubleshooting

## Connection Issues

### Agent won't connect

**Symptom:** Agent starts but no session appears in the TUI.

**Check these in order:**

1. **Firewall** — Can the agent reach your server? Test with `curl` or `nc` from the target.

2. **Transport match** — Server and agent must use compatible transports (e.g., `ws` ↔ `ws`; exceptions: `doh` on agent pairs with `dns` on server, and a child agent connecting through a parent's `relay` tunnel speaks `raw` TLS/mTLS end-to-end to the server).

3. **TLS fingerprint** — If using TLS (default), the agent needs the matching `--fp` prefix (at least 4 bytes, e.g. `AB:CD:EF:01`). Copy it from the server startup output or press `F` in the TUI.

4. **Port** — Make sure the server port isn't already in use. Check with `ss -tlnp | grep PORT`.

### Agent connects then immediately disconnects

**Symptom:** Session appears briefly then disappears.

- **TLS / mTLS mismatch** — Wrong `--fp`, or server has mTLS active (`--mtls` or after WebUI Payload Gen) and the client didn't present a CA-signed client cert (`--client-cert`/`--client-key`).
- **Keepalive timeout** — If the network is very slow (e.g., DNS transport), keepalive might timeout. Check server logs for keepalive errors.

### Session shows as disconnected but agent is still running

**Symptom:** TUI shows red dot (`●`), agent process is alive.

- **Network interruption** — The underlying connection broke. `burrow agent` defaults `--max-retries` to `3` (pass `--max-retries 0` for infinite retries) with exponential backoff capped at 15 minutes (60 seconds on the stager).
- **Kill the agent and restart** — If auto-reconnect isn't working, restart the agent.

---

## SOCKS5 Issues

### "connection refused" through proxychains

- Is SOCKS5 actually started? Check the TUI — the `S` flag should be active.
- Is it on the right address? Default is `127.0.0.1:1080+(index%20)`. Check with `ss -tlnp | grep 1080`.
- Does your `/etc/proxychains4.conf` match? Should be `socks5 127.0.0.1 1080`.

### Proxychains hangs on DNS resolution

While Burrow's SOCKS5 server supports RFC 1928 `UDP ASSOCIATE`, `proxychains`'s `proxy_dns` intercepts resolver calls using TCP to a hardcoded public resolver IP that may be unreachable from an internal pivot.

**Fix:** Either comment out `proxy_dns` in `/etc/proxychains4.conf`, run `burrow proxy dns -f <internal-dns>:53 -s 127.0.0.1:1080`, or use TUN mode (`Ctrl+T`) where UDP DNS works natively.

### Slow performance through SOCKS5

- Each connection has a SOCKS5 handshake overhead (a few round trips)
- For heavy scanning, TUN mode is faster (no per-connection handshake)
- If using DNS transport underneath, everything will be slow — that's the transport, not SOCKS5

---

## TUN Issues

### "create TUN: operation not permitted"

**Cause:** Server needs root (or CAP_NET_ADMIN) to create the TUN interface.

**Fix:** Run server with `sudo`:
```bash
sudo burrow server --listen 0.0.0.0:11601
```

### TUN starts but traffic doesn't flow

**Check routes:**
```bash
ip route | grep burrow0
```
Did you add routes for the target network? Press `r` in TUI detail view.

**Check interface:**
```bash
ip addr show burrow0
```
Should show `240.0.0.1/32` and UP state.

**Check agent-side:** Is the agent still connected? Can the agent reach the target?

### "TUN already active on session X"

Only one session can own TUN at a time. Stop TUN on the current session first (`Ctrl+T`), then start it on the new one.

---

## TAP Issues

### TAP starts but tools can't reach targets

1. **Did Burrow assign the IP?** Check the TUI detail view — it should show `TAP 10.10.10.200/24` with your assigned address. If it shows `TAP ▲` without an address, the IP wasn't assigned.

2. **Is the IP in use by another machine?** If you picked an IP that's already taken, you'll get ARP conflicts. Pick a different one — delete the TAP (`Ctrl+A` to stop), restart with a new IP.

3. **Is the agent on the same network as your targets?** The agent needs to be on the same subnet as the hosts you're trying to reach.

### Windows port 445 conflict (reverse tunnel)

**This is the #1 gotcha with NTLM relay through a Windows agent.**

If you set up a reverse tunnel on a Windows agent for port 445 (e.g., `0.0.0.0:445 → 127.0.0.1:445`), the tunnel may show "active" but receive **zero traffic**. The Windows kernel SMB driver (`srv2.sys`, PID 4) binds port 445 at the kernel level and intercepts all inbound connections before userspace (including Burrow) ever sees them.

**Symptoms:**
- Tunnel shows "active" with 0B in/out
- Coercion reports "Exploit Success" but ntlmrelayx gets nothing
- `netstat -ano | findstr :445` shows PID 4 (System) owns the port

**Fix options:**
1. **Use TAP instead** (recommended for Linux agents with root) — `Ctrl+A` gives you an IP on the target subnet. The agent needs root for the raw socket. No port conflicts.
2. **Stop SMB on the Windows agent:**
   ```powershell
   sc.exe stop LanmanServer
   sc.exe stop srv2
   sc.exe stop srvnet
   ```
   Then recreate the 445 tunnel.
3. **Use a Linux agent for the listener** — Linux has no kernel SMB driver competing for port 445.

The same issue applies to ports 135 (RPC) and 139 (NetBIOS) on Windows.

### Nested agent topology (agent through agent)

When deploying a second agent through an existing pivot session, create a **`relay`** tunnel (`StreamAgentRelay` `0x08`) on the first session (`t` in TUI → `Direction: relay`, or `POST /api/sessions/{id}/tunnels` with `"direction": "relay"`):

```
Pivot session: relay tunnel listening on 0.0.0.0:11602
Internal agent: burrow agent -c PIVOT_IP:11602 --fp AB:CD:EF:01
```

The internal agent connects to `PIVOT_IP:11602`, negotiates end-to-end TLS/mTLS directly with your server over stream `0x08`, and registers as an independent child session (`ParentSessionID` tracked in `burrow topology`).

---

## Tunnel Issues

### Port forward isn't accepting connections

- Check if the tunnel is in "active" state in the TUI
- Check if the local port is already in use: `ss -tlnp | grep PORT`
- If the tunnel shows an error, delete it (`Ctrl+D`) and recreate it

### Reverse port forward — clients can't connect to agent

- Is the agent actually listening? The `remote` tunnel tells the agent to bind a port.
- Firewall on the agent host may block inbound connections.
- Check the IP — clients on the remote network connect to the agent's IP, not yours.

---

## Performance

### General slow performance

**Check the transport.** DNS and ICMP transports have small per-packet payloads (~1–5 KB/s). If you started with DNS/ICMP, switch to a faster transport when possible.

**Check latency.** The TUI shows RTT per session in milliseconds. High RTT means every operation takes longer.

### Large file transfers are slow

File transfers go through the yamux-multiplexed session. They share bandwidth with everything else. For large files, consider:
- Using scp/sftp through a port forward (dedicated connection)
- Compressing before transfer
- Using a faster transport

---

## Build Issues

### Cross-compilation for Windows / macOS

Platform-specific networking stubs ensure `make build` cross-compiles cleanly with `CGO_ENABLED=0`:
- `internal/tun/tun_windows.go` & `tap_windows.go` — Server-side TUN/TAP stubs on Windows
- `internal/tun/rawsock_windows.go` — Agent-side Windows TAP implementation
- `internal/tun/rawsock_stub.go` — Agent-side raw-socket stub on macOS (`darwin`)

### "CGO_ENABLED=0" related errors

Burrow must be built with `CGO_ENABLED=0` for static binaries. All dependencies must be pure Go. If you're adding dependencies, verify they don't require CGO.
