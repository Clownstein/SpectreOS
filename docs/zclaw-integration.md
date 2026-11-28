# ZClaw Integration

Optional, opt-in notifications to a locally running ZClaw assistant gateway
over a loopback-only HTTP webhook.

## Configuration

Create `<data-root>/zclaw.conf` (`~/.local/share/spectre-os/zclaw.conf` on
Linux):

```text
enabled=true
host=127.0.0.1
port=18789
secret=<your-zclaw-webhook-secret>
```

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `false` | `true`/`1`/`yes` to enable; anything else disables |
| `host` | `127.0.0.1` | **must be loopback** — `localhost`, `127.*`, `::1`; anything else is rejected at load and again at send |
| `port` | gateway default | 1–65535; non-numeric or out-of-range fails the whole config |
| `secret` | — | required when enabled; sent as the `X-Webhook-Secret` header |

Parser rules: `key=value` lines, `#` comments, whitespace trimmed. A
malformed line, a control character anywhere in a value (headers are built
from these strings — a stray CR inside a secret must never reach the wire),
an out-of-range port, or `enabled` without `secret` fails the *entire*
config — there is no partial-enable state.

## What gets sent

A minimal JSON webhook:

```text
POST /webhook HTTP/1.1
X-Webhook-Secret: <secret>
{"type":"message","content":"<terse metadata-only summary>"}
```

- Content is bounded to 1–1024 characters and deliberately contains only
  metadata (module name, event type, counts) — never evidence payloads,
  database contents, or secrets.
- The secret is never logged, never written to the investigation database,
  and never appears in event details.
- Delivery failure is silent-by-design at the call site — the notification
  is best-effort and never blocks or fails the module action that produced
  it.

## Which actions notify

INTEL (advisory import/correlation completion), FORENSIC (export and
verification outcome), and other module actions that produce a notable
result emit a short notification when the integration is enabled.

## Security properties

- **Loopback only**: the client refuses non-loopback hosts at both config
  load and send time, and only numeric IPv4 loopback literals are connected
  — no DNS, so no DNS-rebinding tricks.
- **Opt-in**: absent or disabled config means zero outbound connections.
- **Metadata-only**: the webhook is a notification channel, not a data
  export channel; evidence and database rows stay local.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| "zclaw gateway unreachable" | gateway not running, or wrong `port` |
| Integration never fires | `enabled` unset, or config failed to load (check for malformed line/control chars) |
| "enabled but no webhook secret" | `secret` missing while `enabled=true` |

See `docs/security-model.md` for how ZClaw fits the overall trust boundary.
