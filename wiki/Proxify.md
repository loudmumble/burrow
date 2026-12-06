# Proxify — Transparent SOCKS5 Proxying

`burrow proxify` runs a command with its outbound TCP connections routed through a SOCKS5 proxy — using a Linux network namespace (root), an `LD_PRELOAD` shared library (non-root Linux), or proxy environment variables (Windows and opt-in macOS).

## Modes

### Root Mode (Linux Network Namespace)

Creates an isolated Linux network namespace with a veth pair and DNAT rules to transparently redirect TCP traffic through the SOCKS5 proxy.

```bash
# Route nmap through SOCKS5 (Linux root required)
sudo burrow proxify -s 127.0.0.1:1080 -- nmap -sT -Pn 10.0.0.0/24

# Route any command
sudo burrow proxify -s 127.0.0.1:1080 -- curl http://10.0.0.5/

# Chain through an upstream SOCKS5 proxy (Linux root mode only)
sudo burrow proxify -s 127.0.0.1:1080 --next-hop 127.0.0.1:9050 -- curl http://10.0.0.5/

# Suppress informational output
sudo burrow proxify -s 127.0.0.1:1080 -q -- curl http://10.0.0.5/
```

How it works:

1. Creates a new network namespace with a random name
2. Sets up a veth pair (host end at `240.0.0.1`, namespace end at `240.0.0.2`)
3. Adds a default route and `/etc/netns/<ns>/resolv.conf` (`--dns-forward` IP, unless `--no-dns` is set)
4. Adds a DNAT rule inside the namespace: all outbound TCP is redirected to `240.0.0.1:12345`
5. The transparent SOCKS5 proxy listens on `240.0.0.1:12345`
6. Runs the command inside the namespace and cleans up namespace/rules on exit

> **DNS note:** Namespace DNAT redirects TCP only; to tunnel UDP DNS queries through SOCKS5, run `burrow proxy dns -f <ns>:53 -s 127.0.0.1:1080 -l 240.0.0.1:53` and pass `--dns-forward 240.0.0.1:53`.

### Non-Root Mode (Linux `LD_PRELOAD`)

Uses `~/.burrow/burrow-preload.so` (`contrib/preload.c`) to intercept `connect()` calls for IPv4 TCP sockets and perform an RFC 1928 SOCKS5 handshake. If `~/.burrow/burrow-preload.so` is absent, `burrow proxify` warns and falls back to setting `ALL_PROXY`/`HTTP_PROXY`/`HTTPS_PROXY`.

```bash
# Build and install ~/.burrow/burrow-preload.so automatically
make build-preload

# Run a command through the SOCKS5 proxy (non-root Linux)
burrow proxify -s 127.0.0.1:1080 -- curl http://10.0.0.5/
```

Environment variables respected by `burrow-preload.so`:
- `BURROW_SOCKS5` — SOCKS5 proxy `host:port` (set automatically by `burrow proxify`, and always bypassed to prevent recursion)
- `BURROW_PROXY_LOOPBACK=1` — Opt in to proxying `127.0.0.0/8` loopback destinations (bypassed by default so local IPC/services keep working)
- `BURROW_PROXY_LOG=/path/to/log` — Optional debug log file path

### macOS & Windows (Environment-Variable Mode)

- **Windows:** Sets `ALL_PROXY`, `HTTP_PROXY`, and `HTTPS_PROXY` (plus lowercase variants) to `socks5h://<addr>`.
- **macOS:** Transparent traffic enforcement is not supported on macOS; `burrow proxify` refuses to launch a child silently unless `--allow-env-only` is passed explicitly.
- `--next-hop` is rejected on non-Linux platforms.

## Flags

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--socks5` | `-s` | (required) | SOCKS5 proxy address (`host:port`) |
| `--no-dns` | | `false` | Skip namespace `resolv.conf` setup (Linux root mode) |
| `--dns-forward` | | `8.8.8.8:53` | Nameserver IP written to namespace `resolv.conf` (Linux root mode) |
| `--next-hop` | | | Upstream SOCKS5 proxy for chaining (Linux root mode only) |
| `--allow-env-only` | | `false` | Explicitly allow environment-variable-only proxying on macOS |
| `--quiet` | `-q` | `false` | Suppress all non-error output |

## Traffic Flow

```
Root mode (Linux):
Command → namespace (240.0.0.2) → DNAT → 240.0.0.1:12345 (transparent proxy) → SOCKS5 proxy → target

With --next-hop (Linux root mode):
Command → namespace → DNAT → transparent proxy → next-hop SOCKS5 → local SOCKS5 → target
```

## Limitations

- Root network-namespace mode and `--next-hop` require Linux
- `LD_PRELOAD` intercepts dynamically linked IPv4 TCP `connect()` calls only (no UDP, no IPv6, and statically linked binaries such as Go binaries are not intercepted by `LD_PRELOAD`)
- Environment-variable mode (Windows / macOS `--allow-env-only`) only proxies tools that honor `ALL_PROXY`/`HTTP_PROXY`/`HTTPS_PROXY`
