# Reverse SOCKS5

Reverse SOCKS5 requests the agent to start a SOCKS5 listener on its side and tunnel connections back through the yamux session to the operator. This is useful when you need SOCKS5 access from the agent's network without running a local proxy server first.

## How It Works

1. The operator sends a "start reverse SOCKS5" command to the agent
2. The server **blocks for up to 15 seconds** waiting for the agent to confirm its listener is bound
3. Once the agent confirms, the server records the actual bound address (port comes from the agent, not a prediction)
4. When a client connects to the agent's listener, the agent:
   - Performs a full SOCKS5 handshake with the client
   - Opens a yamux stream (type `0x05`) back to the server
   - Sends the target address over the stream
   - The server dials the target and relays bidirectionally
5. If the agent does not respond within 15 seconds, the command returns an error

The blocking ack ensures that when `rsocks5 start` returns successfully, the listener is actually bound on the agent and ready to accept connections.

## Usage

### TUI

In the session list view, `Ctrl+R` toggles reverse SOCKS5 on the hovered session (`127.0.0.1:1080+(index%20)`), displaying the `E` flag in the session flags column when active.

In the session detail view, `Ctrl+R` toggles reverse SOCKS5 on the selected session.

### Session REPL

```bash
burrow session use <session-id> [--token <api-token>]

burrow> rsocks5 start
burrow> rsocks5 start 0.0.0.0:1080 operator strong-password
burrow> rsocks5 stop
```

### CLI

```bash
# Start an authenticated network-accessible listener on the agent
burrow session rsocks5 start session-abc123 0.0.0.0:1080 \
  --username operator --password strong-password --token <api-token>

# Start with the default loopback address (127.0.0.1:1080)
burrow session rsocks5 start session-abc123 --token <api-token>

# Stop reverse SOCKS5
burrow session rsocks5 stop session-abc123 --token <api-token>
```

### REST API

```bash
# Start reverse SOCKS5
curl -k -X POST https://127.0.0.1:9099/api/sessions/session-abc123/rsocks5 \
  -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' \
  -d '{"listen":"0.0.0.0:1080","username":"operator","password":"strong-password"}'

# Stop reverse SOCKS5
curl -k -X DELETE https://127.0.0.1:9099/api/sessions/session-abc123/rsocks5 \
  -H "Authorization: Bearer <token>"
```

The POST request blocks for up to 15 seconds waiting for the agent to confirm the listener is bound. On success it returns `"status": "requested"` and the listen address. If the agent does not respond within 15 seconds the request returns an HTTP 500 error.

## Protocol

Reverse SOCKS5 uses yamux stream type `0x05` for TCP (`CONNECT`) and `0x07` (`StreamReverseSOCKS5UDP`) for RFC 1928 `UDP ASSOCIATE`. On TCP streams (`0x05`), the agent sends a 2-byte address length followed by the target address; the server dials the target from the operator's network, writes a 1-byte dial-status reply (`0x01` succeeded, `0x00` failed), and relays bidirectionally.

## Security Considerations

- Reverse SOCKS5 defaults to `127.0.0.1:1080`, which limits unauthenticated access to the agent host
- Non-loopback and wildcard listeners require both a SOCKS5 username and password
- Use unique, strong credentials whenever clients outside the agent host need access
- The operator can send a stop command at any time to tear down the listener
