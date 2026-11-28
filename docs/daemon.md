# spectre-daemon

The background helper process: owns deception listeners and persists probe
telemetry to the investigation database. The UI never listens on the network
itself — all deception work happens here under an authenticated control
channel.

## Running it

```text
spectre-daemon [--control-port 44170] [--db PATH] [--deception-port PORT]
               [--deception-host ADDR] [--control-socket PATH]
```

| Option | Default | Purpose |
| --- | --- | --- |
| `--db PATH` | `<data-root>/investigation.db` | Investigation database to open/migrate |
| `--control-socket PATH` | platform default | Unix-domain control socket (Linux/Unix only) |
| `--control-port N` | `44170` | TCP control port (Windows builds only; binds `127.0.0.1`) |
| `--deception-port N` | `0` (off) | Start a deception listener immediately on this port |
| `--deception-host ADDR` | `0.0.0.0` | Bind address for deception listeners |

On startup the daemon prints its listening endpoint, e.g.
`spectre-daemon listening on unix:/run/user/1000/spectre-os/daemon.sock`.

## Control protocol

Line-oriented; one command per line, multiple commands per connection.

**Every command requires authentication:**

```text
AUTH <40-hex-token> <COMMAND>
```

- The token is 160 bits of randomness written to `<data-root>/control-token`
  with owner-only permissions, created exclusively on first run and reused
  across restarts so the UI and daemon stay in sync. Unsafe, malformed, linked,
  or incorrectly owned token files are rejected instead of overwritten.
- Comparison is constant-time. Wrong or missing credentials get
  `ERROR authentication failed` / `ERROR authentication required`; commands
  are never dispatched unauthenticated.
- On Unix sockets the peer is additionally verified as the same UID
  (`SO_PEERCRED`).
- Client control requests are limited to one line of at most 4,095 bytes. The
  caller's timeout covers connect, request write, and response read as one
  deadline.

### Commands

| Command | Response | Effect |
| --- | --- | --- |
| `PING` | `OK pong` | liveness check |
| `STATUS` | `{"daemon":"running","deception":bool,"deception_port":N,...}` | listener and telemetry health, including the last listener start error |
| `START_DECEPTION [port]` | `OK deception_port=N` or `ERROR …` | start listener (default 47080; valid range 1024–65535) |
| `STOP_DECEPTION` | `OK deception stopped` | stop the listener |
| `SHUTDOWN` | `OK shutting down` | graceful exit |

Unauthenticated or unknown lines return `ERROR …` strings.

## Probe telemetry

Each accepted deception connection produces a persisted
`deception.listener.connection` event (severity Medium) containing the peer
address and a protocol/method classification. Request targets, headers, and
payload bytes are not persisted because they may contain credentials or other
sensitive values. These events land in the shared investigation database and
appear in the DECEPTION page and the timeline.

## Files and permissions

| Path | Notes |
| --- | --- |
| `<data-root>/control-token` | Unix mode 0600 or a protected owner-only Windows DACL |
| Control socket directory | `chmod 0700`; the daemon **refuses to start** if it cannot restrict the directory it doesn't control |
| `<data-root>/investigation.db` | shared with the app; daemon serializes its own access with an internal mutex |

## Security notes

- Decoy responses are fixed strings — no attacker content is ever reflected.
- The control channel is local-only by construction (Unix socket or loopback
  TCP); combined with the token this limits control to processes running as
  the same user.
- The daemon holds no privileged state beyond its database handle and the
  deception sockets; killing it is safe — events already persisted remain.
