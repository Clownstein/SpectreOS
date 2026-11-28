# Evidence and Forensics

SPECTRE OS treats everything as an investigation: every module action
persists timestamped events, artifacts are registered with integrity
digests, and records can be exported to a verifiable bundle containing a
consistent SQLite snapshot and the registered evidence payloads.

## The investigation database

A single SQLite database at `<data-root>/investigation.db` (schema v16).
All writes are parameterized SQL.

The database is capped at 16,384 SQLite pages (64 MiB with the current
4 KiB page size), with a 2 MiB per-connection page cache, file-backed temporary
tables, and automatic WAL checkpoints every 256 pages. If history reaches the
database cap, new writes fail visibly; records are never silently pruned or
truncated. Existing databases already larger than the cap remain readable and
are not shrunk automatically.

| Table | Written by | Contents |
| --- | --- | --- |
| `events` | every module, daemon, runtime | The investigation timeline — module, severity, event type, timestamp, summary, details JSON, correlation id |
| `cases` | FORENSIC/case workflows | Case records (id, title, status, timestamps) |
| `case_notes` | case workflows | Notes attached to cases |
| `devices` | RADAR | Network topology devices (first/last seen) |
| `baselines` | RADAR | Topology baseline snapshots with member devices |
| `usb_devices` | TRUST | USB inventory records |
| `file_anchors` | TRUST | File-hash anchors and verification status |
| `advisories` | INTEL | Cached advisory records |
| `advisories_search` | INTEL | FTS index (maintained, not exported directly) |
| `advisory_correlations` | INTEL | Advisory↔asset links |
| `packet_annotations` | PACKET | Per-packet annotation records |
| `evidence_items` | FORENSIC, LENS, PACKET | Registered artifacts: path, SHA-256 digest, size, kind, source |
| `evidence_manifests` | FORENSIC | Export manifest records with chain hash |
| `playbook_runs` | LAB | Playbook execution history |
| `module_approvals` | MODULES | Restricted-execution approval audit trail |

The database is **never deleted or truncated** by any workflow — the store
is the audit trail and is designed to outlive the session.

## Evidence items

Any module can register an artifact file: path, kind (`photo`, `pcap`,
`report`, …), SHA-256 digest, byte size, and source. Registration is
idempotent on path — re-registering updates the digest. Live PACKET captures
and the FORENSIC system-evidence report are registered automatically.

## Export bundles

FORENSIC's export writes `exports/<manifest-id>/`:

- `investigation.sqlite3` — a consistent snapshot of the investigation store
- `evidence_items.path` values in the exported database and JSON are rewritten
  to digest-named bundle-relative `evidence/...` paths, so an export does not
  disclose the operator's local data-root paths or original evidence filenames;
  the live investigation database is unchanged
- prior `evidence_manifests.export_path` values in the snapshot are replaced
  with opaque `local-export/...` aliases; the live store retains the original
  export locations
- TRUST file-anchor paths, path-derived IDs, and matching timeline details are
  replaced with per-export random aliases in the snapshot; hashes and statuses
  remain available, while the live store retains the original paths
- `*.json` — readable views of selected tables from that snapshot
- `evidence/` — copies of registered payloads named with the first 128 bits
  of their SHA-256 digest and the `.bin` extension; original filenames are
  omitted from portable exports
- `manifest.json` — per-file SHA-256 and size, a chain hash over the full
  file set, and export metadata

Payload copies are re-verified against their registered digests during
copy; a mismatch aborts the export rather than shipping altered evidence.

The SQLite snapshot also contains tables and columns omitted from the JSON
views, including observations, baseline membership, file anchors, and prior
export manifests. The manifest records table counts and explicitly marks the
bundle complete; the verifier rejects a manifest that declares an incomplete
export. The new export's own
manifest record is written to the live database after the snapshot is taken.
Verification checks the files listed in the manifest; the manifest itself
must be authenticated separately when tamper resistance is required.

## Verification

`verify_forensic_bundle` parses the manifest and re-hashes each listed file.
It rejects unsafe or ambiguous paths and linked files. Pass a previously
trusted manifest SHA-256 to authenticate the manifest; without that digest,
verification establishes internal consistency only. The FORENSIC action
re-verifies its own bundle with the digest calculated when it was created;
manifest records are also listed on the FORENSIC page.

## Operational guidance

- Verify the bundle and retain its manifest digest through a trusted channel
  before retiring or migrating a device.
- A failed verification means tampering or corruption: preserve the bundle
  and investigate rather than re-exporting over it.
- `module_approvals` and `playbook_runs` export too — the bundle includes
  proof of what the operator authorized and ran.
