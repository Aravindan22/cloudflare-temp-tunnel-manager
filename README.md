# Tunnel Dash

A localhost-only web dashboard for managing Cloudflare Quick Tunnels (`cloudflared tunnel --url ...`) with automatic TTL expiration, URL history, audit logging, and live log tailing.

## Requirements

- Python 3.11+
- `cloudflared` installed and available on `PATH` (or configured via `CLOUDFLARED_BIN`)

## Setup

```bash
python -m venv .venv
.venv/bin/pip install -e .
```

For development and tests:

```bash
.venv/bin/pip install -e ".[test]"
.venv/bin/pytest
```

## Configuration (`/etc/tunnel-dash.env`)

Create `/etc/tunnel-dash.env` with restrictive permissions (`0600`):

```bash
sudo install -m 0600 /dev/null /etc/tunnel-dash.env
```

Example `/etc/tunnel-dash.env`:

```ini
DASHBOARD_PASSWORD=change-me-to-a-strong-password
CLOUDFLARED_BIN=cloudflared
DB_PATH=/var/lib/tunnel-dash/db.sqlite
LOG_DIR=/var/lib/tunnel-dash/logs
BIND_HOST=127.0.0.1
BIND_PORT=8080
DEFAULT_TTL_SECONDS=7200
MAX_TTL_SECONDS=43200
MAX_TUNNELS=10
# Optional: if omitted, a random key is generated and saved with 0600 next to DB_PATH
# SECRET_KEY=replace-with-random-secret
```

```bash
sudo chmod 0600 /etc/tunnel-dash.env
```

## Running Locally

```bash
export DASHBOARD_PASSWORD=dev-password
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

Or via `make run`.

## Systemd Deployment

1. Copy the repository to `/opt/tunnel-dash` and create the `.venv` there.
2. Create `/etc/tunnel-dash.env` with `chmod 0600` as shown above.
3. Install and start the unit file:

```bash
sudo cp systemd/tunnel-dash.service /etc/systemd/system/tunnel-dash.service
sudo systemctl daemon-reload
sudo systemctl enable --now tunnel-dash.service
sudo systemctl status tunnel-dash.service
```

## Accessing Remotely via SSH Port Forwarding

The dashboard binds strictly to `127.0.0.1:8080` and should never be exposed directly to the public internet. Forward the port over SSH from your workstation:

```bash
ssh -L 8080:127.0.0.1:8080 user@host
```

Then open <http://127.0.0.1:8080> in your local browser.

## SQLite Backups

Because SQLite runs in WAL mode, use SQLite's online backup command rather than copying the file directly while the service is running:

```bash
sqlite3 /var/lib/tunnel-dash/db.sqlite ".backup /var/backups/tunnel-dash-$(date +%F).sqlite"
```

## Security Notes

- **Localhost only**: `BIND_HOST` rejects `0.0.0.0` and `::`. Always access remotely over SSH port forwarding.
- **Loopback targets only**: `target_url` is restricted to `http://` or `https://` targeting `127.0.0.1`, `localhost`, or `::1` with an explicit port (`1..65535`).
- **Authentication & CSRF**: All UI and API routes require a signed `HttpOnly; SameSite=Lax` session cookie; all mutating requests validate a per-session CSRF token (`X-CSRF-Token` or `csrf_token` form field).
- **Rate limiting**: `POST /login` is rate-limited to 5 attempts/minute and 15 attempts/hour per client IP.
- **No shell execution**: `cloudflared` is spawned directly via `asyncio.create_subprocess_exec` with `shell=False` and `start_new_session=True`.
