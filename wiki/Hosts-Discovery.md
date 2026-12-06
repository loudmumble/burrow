# Hosts Discovery

`burrow session hosts` discovers hosts reachable through an agent session and generates `/etc/hosts` file entries with reverse DNS lookups.

## How It Works

1. Calls the `/api/sessions/{id}/scan` REST API to enumerate hosts on the agent's network
2. Performs reverse DNS lookups (`net.LookupAddr` on the operator host, falling back to `host-<ip-with-dashes>`)
3. Outputs `/etc/hosts`-format entries (e.g., `10.0.0.5  dc01.internal`)
4. Optionally writes entries directly to `/etc/hosts` after interactive confirmation (or `--yes`)

## Usage

```bash
# Show discovered hosts (no file modification) — --subnet is required
burrow session hosts session-abc123 --subnet 10.0.0.0/24 --token <api-token>

# Dry-run: show what would be written to /etc/hosts
burrow session hosts session-abc123 --subnet 10.0.0.0/24 --token <api-token> --apply-dry-run

# Write hosts to /etc/hosts (prompts for confirmation; pass -y to skip)
sudo burrow session hosts session-abc123 --subnet 10.0.0.0/24 --token <api-token> --apply
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--subnet` | (required) | Subnet to scan in CIDR notation (e.g. `10.0.0.0/24`) |
| `--ports` | `22,80,445,3389` | Ports to scan for service detection |
| `--apply` | `false` | Write discovered hosts to `/etc/hosts` (prompts for confirmation) |
| `--yes, -y` | `false` | Skip confirmation prompt when using `--apply` |
| `--apply-dry-run` | `false` | Show what would be written to `/etc/hosts` without modifying it |
| `--token` | `BURROW_API_TOKEN` | API token (inherited from `burrow session`) |
| `--webui` | `127.0.0.1:9099` | Server REST API address (inherited from `burrow session`) |
| `--no-tls` | `false` | Connect to REST API over HTTP instead of HTTPS |

## Output Format

```
10.0.0.1    gateway.internal
10.0.0.5    dc01.internal
10.0.0.25   host-10-0-0-25
```

Entries written with `--apply` are marked with a `# burrow` comment. On each `--apply` run, existing `# burrow` lines in `/etc/hosts` are removed before writing the new entries.

## When to Use

- After scanning a target network through an agent, generate host entries for easy access
- Before running tools that need hostname resolution through the tunnel
- With `burrow proxify` for DNS resolution through the agent's network