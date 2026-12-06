# STDIO Transport

The STDIO transport (`--stdio` or `-t stdio`) uses `os.Stdin` and `os.Stdout` instead of opening a network socket. It is designed for bridging an agent over an existing SSH session, `kubectl exec -i` / `docker exec -i`, or custom pipe into a `--no-tls` Burrow server listener without opening a port on the target.

## How It Works

- The agent reads yamux frames from `os.Stdin` and writes to `os.Stdout` (`-c` / `--connect` is not required)
- Encryption is provided by the outer pipe (e.g., SSH or TLS relay), while the local Burrow server listens with `--no-tls`
- All pivoting methods (SOCKS5, port forwards, TUN) work over STDIO since yamux runs directly over the byte stream

## Bridging Over SSH

```bash
# 1. Start a local plaintext Burrow server on loopback (SSH encrypts the wire)
burrow server --no-tls -l 127.0.0.1:11601 --tui

# 2. Bridge a remote agent's stdin/stdout over SSH (-T disables PTY allocation)
burrow relay --no-tls tcp-connect:127.0.0.1:11601 exec:"ssh -T user@10.10.10.5 burrow agent --stdio"
```

## Container Exec (`kubectl` / `docker`)

> **Important:** Pass `-i` **without** `-t` (TTY line discipline corrupts binary yamux frames).

```bash
# 1. On the operator machine:
burrow server --no-tls -l 127.0.0.1:11601 --tui

# 2. Bridge container stdin/stdout into the local server listener:
burrow relay --no-tls tcp-connect:127.0.0.1:11601 exec:"kubectl exec -i pod-name -- burrow agent --stdio"

# Or via docker:
burrow relay --no-tls tcp-connect:127.0.0.1:11601 exec:"docker exec -i container-id burrow agent --stdio"
```

## Limitations

- STDIO is agent-side only — pair it with a local `burrow server --no-tls` listener via `burrow relay` or `socat`
- Never allocate a PTY (`ssh -t`, `docker exec -it`, `kubectl exec -it`) on the data pipe
- The agent uses `os.Stdin` and `os.Stdout` for binary yamux frames (diagnostics go to `os.Stderr`)