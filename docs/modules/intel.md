# INTEL

Offline advisory (CVE-style) intelligence: a local cache, indexed search, and
explicit asset correlation — no live feeds.

## What it does

- Imports advisory records (id, title, severity, product, version hint,
  published date, reference) into the `advisories` table.
- Maintains a full-text search index (`advisories_search` FTS table) so
  queries stay fast and offline.
- Records **advisory correlations**: explicit links between an advisory and a
  known asset (device, USB device, other record) with the matched field.

## Primary action (press `5`)

1. Reads `<data-root>/intel/advisories.txt` when present; otherwise reads the
   bundled synthetic `intel_advisories.fixture`. The result identifies which
   source was used. A malformed local file fails instead of falling back.
2. Validates the input and upserts each advisory into the cache. Each distinct
   input digest and source gets an import event; unchanged input is reported
   as previously imported.
3. Recomputes correlation records linking advisories to inventory assets.
4. Commits the import and correlation events together, then optionally
   notifies ZClaw when configured.

The import runs on a worker and reports its stage. Press `5` while it is
running to request cancellation; a cancellation before commit rolls back the
entire import. Once committed, the result remains in the investigation store.

To select a local input, create the `intel` directory under the data root and
place the chosen file at `intel/advisories.txt`. Use the same line-oriented
format as the bundled fixture: optional `name` and `retrieved_at` headers,
then `advisory` / `end` records containing `id`, `title`, and optional
`severity`, `product`, `version_hint`, `published_at`, `retrieved_at`,
`source`, `summary`, and `reference` fields. The recorded source is the
operator-selected local-file label, not a full path or the source asserted
inside the file. Input is limited to 4 MiB,
4,096 records, and 8,192 bytes per line; duplicate IDs or fields are rejected.
The input must be a singly linked regular file, and its immediate parent must
not be a link; this also prevents a substituted special file from blocking the import.
The store accepts at most 100,000 advisories and 250,000 correlation records;
an import that would exceed either limit is rolled back rather than deleting
older investigation records. Correlation matching is bounded to 4,096 network
assets and 4,096 USB assets per import. Correlation events are delivered to the
event bus in pages so large imports do not retain every notification in RAM.

## Rows shown on the page

Cached advisories — identifier, severity, title, affected product/version
hint — plus correlation records where they exist.

## Data written

| Table | Written by |
| --- | --- |
| `advisories` | upserted advisory records |
| `advisories_search` | FTS index over title/product/reference (maintained, not user-facing) |
| `advisory_correlations` | advisory↔asset link records with matched field |
| `events` | import and correlation events |

## Interpreting results

- `INTEL local import` or `INTEL synthetic fixture` identifies the source;
  the counts are advisories processed and asset links resolved in that run.
- `input previously imported` means the same source and input digest already
  produced an import event; it does not assert that the cache is unchanged.

## Limitations

- There is no network feed or vulnerability scoring beyond what each record
  declares. Supply updated local files explicitly.
- Correlations are string/field matches against known inventory; they are
  historical leads to review, not confirmed or necessarily current exposure.
