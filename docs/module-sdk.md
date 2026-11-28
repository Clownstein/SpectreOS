# Module SDK

SPECTRE OS loads declarative extension modules described by
`*.module.json` manifests. Modules are discovered, validated, shown in the
MODULES page, and run through mediated declarative actions. Executable
`command` actions run inside a Linux namespace sandbox after content-bound
operator approval; they are refused on non-Linux platforms.

## Discovery

| Location | Contents |
| --- | --- |
| `<data-root>/modules/*.module.json` | user-installed modules |
| `assets/modules/*.module.json` | bundled declarative modules |

Discovery examines at most 512 directory entries and 256 manifests. Each
manifest is limited to 65,536 bytes. Linked manifests and unsafe paths are
rejected.

## Manifest schema

```json
{
  "id": "example-home-lab",
  "version": "1.0.0",
  "display_name": "Example Home Lab Inspector",
  "permissions": ["state.read_local", "events.emit"],
  "hardware": ["wifi"],
  "actions": [
    {"id": "inspect", "title": "Inspect local state", "kind": "inspect"},
    {"id": "report", "title": "Record a summary", "kind": "report"}
  ],
  "events": {"emits": ["modules.example.observation"]}
}
```

| Field | Rules |
| --- | --- |
| `id` | required identifier, at most 64 bytes |
| `version` | required numeric `major.minor.patch` string, at most 32 bytes |
| `display_name` | required printable text, at most 80 bytes |
| `permissions`, `hardware` | optional string arrays, at most 32 entries; identifiers are at most 64 bytes |
| `actions` | required array with 1–32 actions; each action has a unique identifier, title (at most 80 bytes), and kind (`inspect`, `analyze`, `report`, or `command`) |
| `events.emits`, `events.subscribes` | optional arrays with at most 64 identifiers each; each identifier is at most 64 bytes |
| `args` | optional `command` string array with at most 32 entries of at most 256 bytes each |
| `entry` | required for `command`; relative `.py` path, at most 120 bytes, with no `..` or backslash |
| `runtime` | required value `python` for `command` actions |
| `timeout_ms` | optional integer from 250 through 10,000; default 3,000 ms |

The JSON parser limits nesting to 32, rejects duplicate keys, and validates
number and Unicode escape syntax. Oversized arrays and fields fail validation
without being retained in the module metadata.

## Permissions and mediated actions

Every action requires at least one `*.read_local` permission. `report` also
requires `events.emit` and a declared event type. The runtime only exposes
bounded local summaries; it does not provide modules with direct database
handles.

Manifests requesting `system.*`, `database.*`, `credentials.*`,
`network.write`, or `process.*` fail validation, except that
`process.execute_restricted` is accepted as a declaration for a `command`
action and is required for it.

## Executable actions

On Linux, `command` actions execute under a namespace sandbox:

- user + mount + network namespaces (`CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWNET`),
  with namespace root mapped to the caller's real uid/gid;
- the visible filesystem is a tiny tmpfs carrying read-only binds of the
  interpreter trees and the module directory at `/module` — host files,
  the module tree, and system paths are invisible or read-only;
- the network namespace has no external connectivity;
- CPU/address-space/file-size rlimits fail closed, the environment is
  scrubbed, inherited descriptors are closed, and the timeout kills the
  whole process group so descendants cannot escape enforcement — including
  processes that close stdout/stderr or leave a descendant holding them open;
- approved entry-script bytes are read once, digest-verified, copied into
  the child-private jail filesystem, and only that private verified copy is passed
  to Python, closing the rehash-to-exec replacement race;
- every boundary fails closed: if namespaces, mounts, or exact-content
  verification cannot be completed, the module is never executed.

On Windows and macOS `command` actions are always refused.

stdout must be one bounded JSON
document with an `events` array, for example:

```json
{"events":[{"event_type":"modules.example.observation","summary":"Local observation","severity":"low","details":"bounded text"}]}
```

At most eight events are accepted. Each event type must be declared in
`events.emits`; summary text is limited to 240 bytes, details to 1,000 bytes,
and high/critical severity is rejected. Persistence remains mediated by the
runtime.

## Approval flow

Execution requires a three-press sequence on the MODULES page:

1. **Request** — the review prompt lists declared permissions and the
   sandbox contract; an unapproved record is persisted.
2. **Approve** — the record is marked approved.
3. **Execute** — the action runs in the sandbox.

Approval is bound to content: the persisted key is a combined SHA-256 of the
manifest file and the entry-script bytes. Modifying either file invalidates
the approval and restarts the sequence. Before launching, the runtime
re-hashes the script and the sandbox verifies/copies those exact bytes into
its private jail; a swap before or after hashing cannot cause different
content to execute. Approval records persist in `module_approvals` and appear
in forensic exports as the audit trail.

The bundled `restricted-example` module demonstrates the full contract
end-to-end; it does not establish live hardware access.
