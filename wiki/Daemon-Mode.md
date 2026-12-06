# Daemon Mode

Run the Burrow server as a background daemon process with `--daemon`.

## Usage

```bash
# Start server as daemon (--log-file is required)
burrow server --daemon --log-file /var/log/burrow.log

# With additional flags
burrow server --daemon --log-file /var/log/burrow.log --webui --mcp-api
```

> **Note:** `--log-file` is required when using `--daemon`. The daemon cannot write to stderr after detaching, so a log file must be specified.

## How It Works

When `--daemon` is specified:

1. The server forks a child process
2. The parent exits immediately
3. The child continues running in the background
4. A PID file is written to `~/.burrow/burrow.pid` (or `/run/burrow.pid` if `$HOME` is unavailable)

The daemon uses a re-exec pattern with `--_child` (hidden flag) to signal the child process. The `BURROW_DAEMON=1` environment variable is also set.

## Stopping

```bash
# Send SIGTERM to the PID in the PID file
kill $(cat ~/.burrow/burrow.pid)

# Or find and kill by process name
pkill -f "burrow server"
```

## Systemd

A systemd unit file is provided at `contrib/burrow-server.service`:

```ini
[Unit]
Description=Burrow Pivot Server
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/burrow/server.yaml

[Service]
Type=simple
ExecStart=/usr/local/bin/burrow server --config /etc/burrow/server.yaml
Restart=on-failure
RestartSec=5s
UMask=0077
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Install:

```bash
sudo mkdir -p /etc/burrow && sudo cp burrow.example.yaml /etc/burrow/server.yaml
sudo cp contrib/burrow-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now burrow-server
```

## Flags

| Flag | Description |
|------|-------------|
| `--daemon` | Run as background daemon (fork child process) |
| `--log-file` | Log output path (required when `--daemon` is set) |