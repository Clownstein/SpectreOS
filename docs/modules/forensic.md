# FORENSIC

Evidence acquisition, integrity verification, and complete export bundles.

## What it does

- Collects a **volatile system evidence report**: read-only bounded metadata
  (kernel release, hostname, uptime, memory summary, network interfaces,
  power supplies, USB sysfs entries) — no credentials, no user file contents.
- Registers evidence items (files, captures, reports) with SHA-256 digest and
  size for integrity tracking.
- Produces a complete, tamper-evident **export bundle** of the investigation
  database plus evidence payloads, then verifies it.

## Primary action (press `5`)

Requires the investigation database to be open.

1. Writes the system evidence report into the export area and registers it
   as an evidence item.
2. Creates a consistent SQLite snapshot of all investigation tables and JSON
   views of the tables listed below.
3. Copies each registered evidence payload into `evidence/`, verifies each
   copy against its recorded digest (mismatch = export failure).
4. Writes `manifest.json` containing a hash chain over all files, registers
   the manifest in `evidence_manifests`, and re-verifies the finished bundle.
5. Reports the outcome (and optionally notifies ZClaw when configured).

The operation runs on a worker. Press `5` while it is running to request
cancellation. An interrupted export may leave a partial directory, which must
not be treated as a completed bundle. If cancellation occurs after the
manifest was registered but during verification, the application reports
that verification was cancelled and records that outcome; re-verify the
bundle against its stored manifest digest before use. The UI shows the current
export stage rather than percentage progress.

## Export bundle contents

A directory `exports/<manifest-id>/` containing:

| File | Contents |
| --- | --- |
| `events.json` | Security events (the investigation timeline) |
| `investigation.sqlite3` | Complete point-in-time database snapshot, including tables without JSON views |
| `cases.json` | Case records |
| `evidence_items.json` | Evidence registrations (path, digest, size, kind) |
| `devices.json` | RADAR device inventory |
| `usb_devices.json` | TRUST USB inventory |
| `advisories.json` | INTEL advisory cache |
| `advisory_correlations.json` | Advisory↔asset correlation records |
| `packet_annotations.json` | Packet annotations |
| `case_notes.json` | Case notes across all cases |
| `baselines.json` | RADAR baseline records |
| `playbook_runs.json` | LAB playbook run history |
| `module_approvals.json` | Module approval audit trail |
| `evidence/` | Copies of registered payloads named with the first 128 bits of their SHA-256 digest and `.bin`; original filenames are omitted |
| `manifest.json` | Per-file SHA-256 + sizes, a complete flag, table counts, and a chain hash over the file set and export metadata |

## Verification

`verify_forensic_bundle` re-reads the manifest, rehashes every listed file,
and compares against the recorded digests and chain hash. Manifest paths are
constrained to the bundle directory (absolute paths and `..` are rejected),
so verification can never be tricked into reading outside the export. Any
altered or missing listed file, added unlisted file, or linked/non-regular
entry fails verification and is named in the mismatch list.

## Rows shown on the page

Evidence manifest records — manifest id, export path, event/case counts, and
the chain hash — plus recent forensic events.

## Case workflows

The CASE page manages records under `<data-root>/case/`. The default case is
created automatically. Optional operator files are read as bounded,
non-linked files:

- `new-case.txt`: `title=` (required) and `description=` (optional); a stable
  content-derived ID makes retrying creation idempotent.
- `selected.txt`: one case ID. It overrides the current selection; without it,
  a just-created case is selected for this action, otherwise CASE uses `default`.
- `status.txt`: exactly `open` or `closed`; status changes and authored notes
  are recorded in the event timeline.
- `note.txt`: optional operator-authored note, up to 8 KiB. A repeated note
  is idempotent. Without this file, pressing `5` adds a current investigation
  snapshot note, as before.

The current application exposes case editing through these data-root files,
not an in-app text editor. Every value is validated before it is stored, and notes are
parameterized SQLite data. Case status updates and note-plus-event writes use
transactions; cases and notes are never deleted by these workflows.

LENS, PACKET, and volatile FORENSIC evidence acquisitions are attached to the
case named by `selected.txt`; with no selection they use `default`. A FORENSIC
export still contains the complete investigation store, while its manifest
and local manifest record identify the operator-selected case.

## Interpreting results

- `export N events, M cases` — bundle size written.
- `verified` — post-export verification passed; the bundle is self-consistent.
- A verification mismatch means the bundle was modified after export —
  investigate rather than re-export over it.

## Guarantees and limits

- The investigation database is **never deleted or truncated** by export or
  any other workflow.
- Export is a point-in-time snapshot; subsequent events require a new export.
- Payload copies failing their registered digest abort the export — the
  bundle never silently contains altered evidence.
