# MODULES

The declarative module manager — discovers, validates, approves, and runs
extension modules described by `*.module.json` manifests.

## What it does

- Scans the module directory for `*.module.json` manifests (user directory
  under the data root, plus bundled `assets/modules/`).
- Validates each manifest: schema, action kinds, permissions, entry-point
  safety, and the denied-permission list.
- Runs mediated declarative actions. Linux executable `command` actions run inside the enforced namespace sandbox after content-bound approval; other platforms refuse them.

## Primary action (press `5`)

Executable `command` actions run inside the Linux namespace sandbox
(read-only filesystem binds, no network, rlimits, process-group timeout)
after a content-bound three-press sequence: **request** (review permissions),
**approve** (persisted), **execute**. The approval key is a combined SHA-256
of the manifest and the exact script bytes — modifying either file
invalidates it, and the runtime re-hashes the script before launching.
Non-Linux platforms always refuse execution.

Inspect/analyze/report actions that need no privileged permission execute on
a single press without approval.

To choose a module and action, put a selection in
`<data-root>/modules/selected.txt`:

```text
source=user
manifest=my-module.module.json
action=inspect-topology
```

`source` may be `user`, `bundled`, or `fixture`. For a fixture selection,
omit `manifest`. The manifest name must be a single `.module.json` filename
within its source, and the action must be declared in that manifest. With no
selection file, a single valid user module uses its first action; if no user
module is installed, the synthetic fixture is selected. Multiple user
modules require an explicit selection.

## Manifest essentials

```json
{
  "name": "restricted-example",
  "version": "1.0.0",
  "permissions": ["filesystem.read_local", "process.execute_restricted"],
  "actions": [
    { "id": "enumerate", "kind": "command", "entry": "scripts/enum.py",
      "runtime": "python", "timeout_ms": 5000 }
  ]
}
```

Action kinds: `inspect`, `analyze`, `report`, `command`. `command` actions
must declare `runtime: "python"` and a `*.py` entry contained inside the
module directory (verified canonically — symlink escapes are refused).

Denied permissions — a manifest requesting any of these is rejected at
validation: `system.*`, `database.*`, `credentials.*`, `network.write`,
`process.*` (except `process.execute_restricted`).

## Security properties

- No restricted child is launched while the isolation boundary is incomplete.
- Modules never get database write access — output is validated by
  `module_runtime` (bounded events, declared types only, high/critical
  severity refused) before anything persists.
- Approval records are an audit trail — they appear in forensic exports.

## Rows shown on the page

Discovered user modules and their validation status and available actions.

See `docs/module-sdk.md` for the full manifest schema and the restricted
output contract.
