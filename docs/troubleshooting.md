# Troubleshooting

## Modules and the MODULES page

| Symptom | Cause / fix |
| --- | --- |
| Module shows a validation error | Manifest is malformed — read the inline error; common causes: denied permission (`system.*`, `database.*`, `credentials.*`, `network.write`, `process.*`), `command` action without `runtime: "python"` or a non-`.py` entry, JSON depth >32, duplicate keys |
| Action is rejected during manifest validation | Check the inline permission/schema error; `command` actions require `process.execute_restricted` and a local-read permission |
| `command` action refused | On Windows/macOS execution is never available. On Linux, complete the three-press approval sequence (request, approve, execute); a changed manifest or script restarts it. Persistent refusal means namespace setup failed — check that user namespaces are permitted (`/proc/sys/user/max_user_namespaces` nonzero, no restrictive seccomp) |
| Approval is requested or appears forgotten | The current UI does not request executable-module approval; historical approval records do not authorize command execution |
| Entry is refused | The script entry must remain inside the selected module directory; symlinks and `..` escapes are rejected |

## Daemon / DECEPTION

| Symptom | Cause / fix |
| --- | --- |
| `ERROR authentication required/failed` | Missing/wrong token — the UI reads `<data-root>/control-token`; don't hand-edit it |
| Daemon won't start, "control directory" | It refuses to run in a directory it can't `chmod 0700` — check the socket dir's ownership |
| `ERROR deception port must be 1024-65535` | Port out of range — use 1024–65535 |
| No probes ever appear | Listener bound too narrowly or off; default is `0.0.0.0` — check `STATUS` and start with `START_DECEPTION` |
| Daemon unreachable on Windows | Check it's running (`spectre-daemon.exe`), port 44170, and that Windows socket exhaustion (error 10055) isn't active on the host |

## ZClaw

| Symptom | Cause / fix |
| --- | --- |
| Never notifies | `zclaw.conf` absent, `enabled` unset, or the whole config failed to load (malformed line, control char in a value, missing `secret`, non-loopback `host`) |
| "host must be loopback" | `host` isn't `127.*/localhost/::1` — only loopback is allowed |
| "gateway unreachable" | ZClaw gateway down or wrong `port` |

## Forensics / data

| Symptom | Cause / fix |
| --- | --- |
| Export verification fails | A file was altered post-export — preserve the bundle and investigate; don't overwrite |
| Missing events on a page | The module's primary action (key `5`) hasn't run yet — rows derive from persisted events |
| Bundle verification "path" error | Manifest path is absolute or contains `..` — verification correctly refused; the bundle is suspect |

## Environment-specific

| Symptom | Cause / fix |
| --- | --- |
| Tests skip socket cases with error 10055 | Windows system-wide socket exhaustion — environmental, not a bug; retry later or confirm with a trivial Python socket bind |
| Build fails LNK1168 | A `spectre_os.exe`/`spectre-daemon.exe` smoke-run process is still alive — `Get-Process spectre* \| Stop-Process -Force` |
| Scripted edit produced garbage newlines | Known heredoc pitfall — `git diff` to find corrupted `\n` literals, fix, rebuild |

## Still stuck?

- `docs/security-model.md` — why a refusal is intentional (fail-closed)
- `docs/daemon.md` — control protocol detail
- `AGENTS.md` — host-specific pitfalls and security invariants
