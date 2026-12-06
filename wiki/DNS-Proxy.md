# DNS Proxy

`burrow proxy dns` runs a DNS forwarding server that resolves queries through a specified upstream resolver, optionally through a SOCKS5 proxy.

## Usage

```bash
# Forward DNS queries to Google DNS
burrow proxy dns --forward 8.8.8.8:53

# Forward DNS through SOCKS5 proxy to reach internal DNS
burrow proxy dns --forward 10.0.0.1:53 --socks5 127.0.0.1:1080

# Custom listen address
burrow proxy dns --forward 8.8.8.8:53 --listen 0.0.0.0:5353
```

## When to Use

The DNS proxy is most useful when combined with `burrow proxify`:

1. Start a SOCKS5 proxy on an active agent session (e.g. `Ctrl+S` in TUI, `burrow session use <id>` → `socks5 start`, or `POST /api/sessions/<id>/socks5`)
2. Start a DNS proxy that resolves through that SOCKS5 listener: `burrow proxy dns -f 10.0.0.1:53 -s 127.0.0.1:1080`
3. Point your resolver or `burrow proxify` at the local DNS proxy — queries traverse the tunnel

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--forward, -f` | (required) | Upstream DNS resolver address (`host:port`) |
| `--socks5, -s` | | SOCKS5 proxy address for DNS resolution |
| `--listen, -l` | `127.0.0.1:5353` | Listen address for DNS proxy |

## How It Works

1. DNS proxy listens on the specified address for DNS queries (UDP)
2. Each query is forwarded to the upstream resolver
3. When `--socks5` is specified, queries are sent as DNS-over-TCP (2-byte RFC 1035 length prefix) through a SOCKS5 `CONNECT` stream to the upstream resolver
4. The response is sent back to the original client

This uses the `miekg/dns` library for DNS message parsing.