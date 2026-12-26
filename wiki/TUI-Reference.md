# TUI Reference

## Views

The TUI has several views, each with its own keyboard shortcuts.

### Session List (Main View)

The first thing you see. Shows all connected agent sessions.

```
╔══════════════════════════════════════════════════════════╗
║ BURROW v4.2.1                                            ║
╚══════════════════════════════════════════════════════════╝

  ● TS· web01        Linux  10.10.0.5       2T1R    1.2K
  ○ ··· dc01         Win    10.20.0.1       0T0R    0B
  ○ ··· jump-host    Linux  10.10.0.50      1T0R    450B

  ↑/k up │ ↓/j down │ enter select │ ^T TUN │ ^A TAP │ ^S SOCKS5 │ ^R rsocks5
  t tunnel │ r route │ x exec │ w dl │ p ul │ n scan │ N results │ P profiles
  l listener │ L label │ y cpy ID │ F fp │ E export │ T topo │ S sleep │ U upgrade │ ^K kill │ ? help
```

**Session flags:** `T` = TUN active, `A` = TAP active, `S` = SOCKS5 active, `E` = Reverse SOCKS5 active, `·` = inactive

| Key | Action |
|-----|--------|
| `↑/k`, `↓/j` | Navigate sessions |
| `g`, `G` | Scroll log panel up / down |
| `Home` | Jump to first session |
| `End` | Jump to last session |
| `Enter` | Open session detail view |
| `Ctrl+T` | Toggle TUN (prompts for route CIDR / stops if active) |
| `Ctrl+A` | Toggle TAP (prompts for IP CIDR / stops if active) |
| `Ctrl+S` | Toggle SOCKS5 proxy on `127.0.0.1:1080+(N%20)` |
| `Ctrl+R` | Toggle reverse SOCKS5 on agent `127.0.0.1:1080+(N%20)` |
| `t` | Add tunnel for hovered session |
| `r` | Add route for hovered session |
| `x` | Execute command on hovered session |
| `w` | Download file from hovered session |
| `p` | Upload file to hovered session |
| `n` | Open scan form for hovered session |
| `N` | View scan results for hovered session |
| `P` | Tunnel profiles menu for hovered session |
| `l` | Add server-wide inbound transport listener |
| `L` | Set label for hovered session |
| `y` | Copy session ID to clipboard |
| `F` | Copy server fingerprint (short 4-byte form, e.g. `AB:CD:EF:01`) |
| `E` | Export engagement data (JSON) |
| `T` | Show network topology view |
| `S` | Send sleep command to hovered session |
| `U` | Push binary upgrade to hovered session |
| `Ctrl+K` | Permanently kill hovered session (with confirm) |
| `?` | 3-page help overlay (`←`/`→` or `Tab` to switch pages) |
| `Ctrl+Q` / `Ctrl+C` | Quit |

### Session Detail View

Opened by pressing `Enter` on a session. Shows tunnels, server listeners, and routes with per-tab navigation.

```
  ● Session: a1b2c3d4  Host: web01  OS: Linux  PID: 1234
  TUN ▲ │ TAP ▲ │ SOCKS 127.0.0.1:1080 │ IPs: 10.10.0.5
  BW: 1.2K in / 3.4K out │ Rate: 500B/s │ RTT: 12ms

  [ Tunnels ]  [ Listeners ]  [ Routes ]
  ─────────────────────────────────
  L  127.0.0.1:3389 → 10.0.0.5:3389  active  1.2K/3.4K
  R  0.0.0.0:445 → 127.0.0.1:445     active  0B/0B

  ↑/k/j/↓ nav │ esc/q back │ ^Q quit │ Tab switch tabs
  t add tunnel │ r add route │ l add listener │ u start tunnel │ ^N stop tunnel │ ^D delete
  x exec │ w dl │ p ul │ ^T TUN │ ^A TAP │ ^S socks5 │ ^R rsocks5
  n scan │ N results │ C chain │ o exec history │ y cpy │ Y cpy row │ F fp
  P profiles │ T topo │ S sleep │ U upgrade │ ^K kill │ ? help
```

| Key | Action |
|-----|--------|
| `↑/↓`, `k/j` | Navigate tunnels/listeners/routes |
| `q`, `Esc` | Back to session list |
| `Ctrl+Q` | Quit TUI |
| `Tab` | Switch between Tunnels, Listeners, and Routes tabs |
| `Home` / `End` | Jump to first / last item |
| `g`, `G` | Scroll log panel up / down |
| `t` | Add tunnel (`local`, `remote`, or `relay`) |
| `r` | Add route |
| `l` | Add server-wide transport listener |
| `u` | Start selected stopped tunnel |
| `Ctrl+N` | Stop selected active tunnel |
| `Ctrl+D` | Delete selected tunnel, listener, or route (with confirmation) |
| `x` | Execute command on agent |
| `w` | Download file from agent |
| `p` | Upload file to agent |
| `o` | View exec history |
| `Ctrl+T` | Toggle TUN (prompts for CIDR / stops if active) |
| `Ctrl+A` | Toggle TAP (prompts for IP CIDR / stops if active) |
| `Ctrl+S` | Toggle SOCKS5 proxy |
| `Ctrl+R` | Toggle reverse SOCKS5 on agent |
| `C` | SOCKS5 chain builder |
| `n` / `N` | Open new scan form / view scan results |
| `T` | Show network topology view |
| `y` / `Y` | Copy session ID / copy selected row |
| `F` | Copy server fingerprint (4-byte short form) |
| `P` | Tunnel profiles (save/load/delete) |
| `S` | Sleep agent (prompts for seconds) |
| `U` | Upgrade agent (prompts for local binary path) |
| `Ctrl+K` | Permanently kill agent (confirm dialog; no reconnect) |
| `?` | Help overlay |

### Adding a Tunnel

Press `t` in either the session list view or the detail view (`Space`/`←`/`→` cycles Direction and Protocol):

```
  Listen Address:  [0.0.0.0:11602]
  Remote Address:  []
  Direction:       [relay]
  Protocol:        [tcp]

  enter save │ esc cancel
```

- **local**: Listen on YOUR machine, forward through agent to `Remote Address`
- **remote**: Listen on AGENT machine, forward back to `Remote Address` on your machine
- **relay**: Listen on AGENT machine and relay child `burrow agent` connections (`StreamAgentRelay` `0x08`) end-to-end to the server (`Remote Address` may be left blank)

### Adding a Route

Press `r` in either view (only relevant when TUN is active):

```
  CIDR (e.g. 10.0.0.0/24): []

  enter save │ esc cancel
```

### Adding a Listener (l)

Press `l` in the session list view or detail view to add an inbound listener on the server:

```
  Transport:      [raw         ◀ raw ▶       ]
  Listen Address: [0.0.0.0:11601             ]
  TLS (y/n):      [y           ◀ y ▶         ]

  enter submit │ tab/↓ next │ shift+tab/↑ prev │ space/←/→ cycle │ esc cancel
```

- **Transport**: Cycle with `space`, `←`, `→` across listenable transports: `dns`, `grpc`, `http`, `icmp`, `quic`, `raw`, `ws` (`doh` and `stdio` are agent-only and excluded).
- **Listen Address**: Pre-populated as plain `host:port` (no URL scheme): `0.0.0.0:53` (`dns`), `0.0.0.0` (`icmp`), `0.0.0.0:443` / `0.0.0.0:80` (`ws`/`http`), `0.0.0.0:11601` (`raw`/`grpc`/`quic`).
- **TLS**: `y` to enable TLS (uses mTLS when mTLS is active on the server via `--mtls` or WebUI `POST /api/payload/gen`).

Active listeners appear in the **Listeners** tab of the session detail view (`[TLS]` or `plain`).

### Starting TUN (Ctrl+T)

Pre-filled with a route suggested from the agent's subnet:

```
┌ Start TUN ──────────────────────────────────────┐
│ Route (CIDR):  [10.10.10.0/24]                  │
│                                                  │
│ enter confirm │ esc cancel                       │
└──────────────────────────────────────────────────┘
```

Starts TUN and adds the route in one step. Press `Ctrl+T` again to stop.

### Starting TAP (Ctrl+A)

Pre-filled with an IP and interface from the agent's subnet:

```
┌ Start TAP ──────────────────────────────────────┐
│ TAP IP (CIDR):              [10.10.10.200/24]   │
│ Agent Interface (blank=auto): []                 │
│                                                  │
│ enter confirm │ esc cancel                       │
└──────────────────────────────────────────────────┘
```

Verify the IP is not already in use on the target network before confirming. Burrow creates the TAP interface, assigns the IP, and adds the subnet route automatically. Press `Ctrl+A` again to stop.

### Delete Confirmation

Pressing `Ctrl+D` on a tunnel or route shows a confirmation:

```
┌──────────────────────────────────────────────────┐
│                                                  │
│  Delete tunnel?                                  │
│  remote 0.0.0.0:445 → 127.0.0.1:445             │
│  (session b040e8bd5711)                          │
│                                                  │
│  Press y to confirm, n or esc to cancel          │
│                                                  │
└──────────────────────────────────────────────────┘
```

### Kill Agent Confirmation

Pressing `Ctrl+K` shows a confirmation before permanently killing the agent (no reconnect):

```
┌──────────────────────────────────────────────────┐
│                                                  │
│  Kill agent?                                     │
│  Session: a1b2c3d4  Host: web01                  │
│  This will permanently disconnect the agent.     │
│  The agent will NOT reconnect.                   │
│                                                  │
│  Press y to confirm, n or esc to cancel          │
│                                                  │
└──────────────────────────────────────────────────┘
```

### Executing Commands

Press `x` in either view:

```
  Command: [whoami]

  enter execute │ esc cancel
```

Output appears in the log panel and is saved to exec history (view with `o`). Exec has a 5-minute timeout.

### File Transfer

Press `w` (download) or `p` (upload) in either view:

```
  Download:
  Remote Path: [/etc/passwd]

  Upload:
  Local Path:  [./payload.exe]
  Remote Path: [/tmp/payload.exe]
```

### Tunnel Profiles (P)

Press `P` to open the profile menu. Profiles save a session's current tunnel configuration so you can reload it later.

```
┌ Tunnel Profiles ────────────────────────────────┐
│                                                  │
│  corp-pivots    (3 tunnels)                      │
│  ▶ dc-access    (2 tunnels)                      │
│  smb-relay      (1 tunnel)                       │
│                                                  │
│  s save │ enter load │ d delete │ ↑/k/↓/j nav   │
│  esc back                                        │
└──────────────────────────────────────────────────┘
```

| Key | Action |
|-----|--------|
| `↑/k`, `↓/j` | Navigate profiles |
| `s` | Save current tunnels as a new named profile |
| `Enter` | Load selected profile (adds tunnels to current session) |
| `d` | Delete selected profile |
| `Esc` | Back to session detail |

Profiles are persisted to `~/.burrow/profiles.json` and shared between TUI and REST API.

### SOCKS5 Chain Builder (C)

Press `C` in detail view (`s` to add a session, `d` to remove, `Enter` to start) to open a single SOCKS5 listener on `127.0.0.1:1090` (incrementing to `1091`, `1092`, etc. for additional chains) across the selected sessions.

### Scan (n / N)

Press `n` to scan a subnet through the agent session:

```
  CIDR (e.g. 10.0.0.0/24): [10.0.0.0/24]
  Ports (default: top 20):  []

  tab/↑/↓ navigate │ p cycle presets │ enter scan │ esc cancel
```

Scan presets (cycle with `p` on the ports field):
- Web (80, 443, 8080, 8443)
- Windows (SMB, RDP, WinRM: 135, 139, 445, 3389, 5985, 5986)
- Linux (SSH, DNS, HTTP: 22, 53, 80, 443)
- Database (MSSQL, MySQL, Postgres: 1433, 3306, 5432, 6379)
- Full Top 100 (1-100)
- Full Top 1000 (1-1000)

Press `N` to view cached scan results:

| Key | Action |
|-----|--------|
| `↑/k`, `↓/j` | Navigate results |
| `a` | Add /24 route for selected host |
| `m` | Add/edit note for selected host |
| `E` | Export scan results |
| `c` | Clear cached results |
| `q`, `Esc` | Back |

## Status Bar

The bottom status bar shows:

```
  burrow │ 14:22:05 │ 3 agents │ TUN: active │ TAP: -- │ R+SOCKS: active │ ▲1.2K ▼3.4K │ Status message...
```

- **agents**: Connected session count
- **TUN / TAP / R+SOCKS**: Active pivot interface indicators
- **▲ / ▼**: Aggregate bytes out / in across sessions
- **Status message**: Last action result or error (auto-clears)

## Health Indicators

Each session has a health dot:

- `●` Green: Active session with `RTT < 500ms`
- `●` Yellow: Active session with unknown RTT or `RTT >= 500ms`
- `●` Red: Disconnected session

## Live Traffic

The TUI refreshes every 500ms (plus instant `EventBus` updates). Each session row/detail shows:
- Bytes in/out totals
- EMA-smoothed bandwidth rate (bytes/second)
- Sparkline of recent bandwidth (last 30 samples)
- RTT in milliseconds (`ms`, from ping/pong)

## Topology View (T)

Press `T` to show a text representation of all connected agents, their tunnels, routes, TUN/TAP state, and discovered hosts. Press `T`, `q`, or `Esc` to return to the session list.
