# Configuration Reference

SPECTRE OS uses small text configuration files; there is no in-app settings
screen. Everything below is optional — defaults are safe.

## `spectre-os.conf` — application configuration

INI-style file. Currently, a single key is recognized:

```ini
[application]
dark_mode=yes
```

| Key | Values | Default | Effect |
| --- | --- | --- | --- |
| `[application] dark_mode` | `yes` / `no` | `yes` | Initial UI theme. Toggled at runtime with key `6` and saved back to the per-user config. |

### File locations and precedence

| Order | Path | Role |
| --- | --- | --- |
| 1 | Per-user: `$XDG_CONFIG_HOME/spectre-os/spectre-os.conf`, else `~/.config/spectre-os/spectre-os.conf` (Windows: `%APPDATA%\spectre-os\spectre-os.conf`) | Loaded first if it exists — this is also where runtime changes are saved |
| 2 | `spectre-os.conf` relative to the working directory (dev: `config/spectre-os.conf`; installed: `/etc/spectre-os.conf`) | Fallback default when no per-user file exists |

If neither file parses, the app logs a warning and uses defaults.

## `zclaw.conf` — optional assistant notifications

Lives in the **user data root** (not the config dir). Full reference in
[zclaw-integration.md](zclaw-integration.md); summary:

```ini
enabled=true
host=127.0.0.1
port=42617
secret=<ZeroClaw webhook secret>
```

| Key | Required | Rules |
| --- | --- | --- |
| `enabled` | yes | `true`/`1`/`yes` to enable; anything else disables |
| `host` | no | Must be loopback (`127.0.0.1`, `localhost`, `127.x`, `::1`); anything else is rejected before connecting |
| `port` | no | 1–65535; default per ZeroClaw (`42617`) |
| `secret` | when enabled | Sent as `X-Webhook-Secret`; control characters rejected |

## `control-token` — daemon shared secret

- Location: `<data root>/control-token`
- Written by `spectre-daemon` on first start if absent; reused across restarts
  so the foreground app and daemon stay in sync.
- Format: 40 lowercase hex characters (160 bits) + newline.
- Permissions: created owner-read-only (`0600`) from the first byte on Linux.
- Regenerating: delete the file and restart the daemon — the app reads the
  file at use time, so both sides pick up the new token. The old token stops
  working immediately.

## Data directory contents

Everything mutable lives under the per-user data root (never `/etc`):

| Path | Owner | Notes |
| --- | --- | --- |
| `investigation.db` | app + daemon | SQLite WAL database; **never deleted** by any workflow |
| `exports/` | app | Forensic export bundles; `exports/captures/` holds live packet captures |
| `playbooks/` | user | `*.playbook` files — see [playbooks.md](playbooks.md) |
| `modules/` | user | `*.module.json` manifests plus module payload files (e.g. `restricted-example/probe.py`) |
| `control-token` | daemon | See above |
| `zclaw.conf` | user | See above |

## Environment variables consulted

| Variable | Used for |
| --- | --- |
| `XDG_CONFIG_HOME` | Per-user config location (Linux) |
| `XDG_DATA_HOME` | Data root (Linux) |
| `XDG_RUNTIME_DIR` | Preferred directory for the daemon Unix control socket |
| `HOME` | Fallback for config/data roots |
| `APPDATA` | Config/data root (Windows) |
| `SPECTRE_CROSS_IMAGE` | Override cross-build Docker image name (development only) |

## Command-line flags

The foreground `spectre_os` takes no arguments. Daemon flags are documented in
[daemon.md](daemon.md#running-it).
