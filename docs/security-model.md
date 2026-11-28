# Security Model

SPECTRE OS is a **defensive** security tool. This page describes the trust
boundaries it enforces and the invariants the implementation maintains.

## Trust boundaries

```
untrusted inputs ──┬── network: deception probes, pcap files, DNS/TLS fields
                   ├── files: manifests, playbooks, configs, fixture data
                   ├── module scripts: restricted Python stdout
                   └── control channel: daemon commands
                        │
                        ▼ enforced boundaries
        parsers (bounded) ── runtime mediation ── sandbox ── auth
                        │
                        ▼
              investigation.db (append-only store)
```

## Invariants

| Boundary | Enforcement |
| --- | --- |
| Declarative modules | No direct database access — `module_runtime` validates and bounds all output before persisting |
| Restricted execution | Linux executable module actions run only inside the enforced user/mount/network namespace sandbox after content-bound approval; every setup failure or other platform refuses execution |
| Approval ≠ execution | Separate key presses; any manifest change invalidates prior approval |
| Daemon control | OS-generated 160-bit `AUTH` token, constant-time compare, owner-only file access, and same-UID peer check on Unix sockets. Unsafe existing token files are rejected rather than replaced. |
| Local sensitive storage | The data root is owner-restricted; database files are created or tightened to owner-only access before SQLite opens them, and ZClaw config files are permission-checked and bounded before parsing. |
| ZClaw channel | Opt-in, loopback-only (enforced at load *and* send), metadata-only content, secrets never logged/persisted |
| SQL | Fully parameterized everywhere — no string-built queries |
| Network input | All parsers bounds-checked: pcap sizes capped (64 MiB / table caps), DNS compression pointers bounded, TLS lengths validated, JSON depth capped at 32 |
| Deception replies | Fixed strings only — attacker content is never reflected |
| Evidence integrity | SHA-256 digest on registration; export re-verifies payload copies; bundle verification confines paths to the bundle dir |
| The database | Never deleted or truncated by any workflow |

## Denied-permission list

Module manifests requesting `system.*`, `database.*`, `credentials.*`,
`network.write`, or `process.*` (other than `process.execute_restricted`)
fail validation. Declarative modules use mediated access to local state.
Executable `command` actions run only on Linux, only inside the enforced
namespace sandbox, and only after content-bound operator approval; every other
platform or setup failure refuses execution regardless of existing approvals.

## What's deliberately out of scope

- **Not an IDS/firewall**: deception listeners observe; they don't block.
- **No remote control plane**: the daemon listens on a Unix socket or
  loopback TCP only; there is no network-facing management surface.
- **No unsandboxed module execution**: executable modules run only on Linux,
  inside the namespace sandbox (read-only filesystem binds, no network,
  rlimits, scrubbed environment, process-group timeout, exact-content
  verified script copy), after content-bound approval. Windows and macOS
  always refuse execution — there is no
  less-restricted fallback path on any platform.
- **Local attacker model**: the token protects the control channel from
  *other* local users; a process running as the same user can read
  `<data-root>` — that's the intended boundary.

## Operational hardening checklist

- Keep `<data-root>` owner-restricted; startup enforces owner-only access on
  supported local filesystems and fails closed when it cannot establish the
  boundary.
- If an older control-token file has unsafe permissions or is malformed, stop
  the daemon and correct or remove that token file before restarting. The
  investigation database must not be removed.
- Executable module approval is content-bound and action-specific. If the
  manifest or entry script changes, review and approve the new content before
  execution; historical approvals never authorize different bytes.
- Use `--deception-host` to scope decoy exposure if `0.0.0.0` is too broad.
- Treat `zclaw.conf` as a secret file (it contains a bearer token).
- The optional ZClaw client accepts only bounded header-safe secrets and
  applies one deadline across loopback connect, request write, and response
  handling. It does not log or persist the secret.
- Verify forensic bundles after transfer; a chain-hash mismatch means
  tampering or corruption — preserve, don't overwrite.
