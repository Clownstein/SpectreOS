# RADAR

Network presence inventory, topology baselines, and drift detection.

## What it does

- Imports device observations (IP, MAC, hostname, vendor) into the persisted
  `devices` table.
- Records import, baseline, and drift events on the investigation timeline.
- Compares the current observation set against its source-specific baseline.
  Historical device records are not treated as the current observation set.

## Primary action (press `5`)

Each press runs the RADAR import workflow:

Inventory collection and baseline comparison run on a background worker. Press
`5` again while it is running to request cancellation; cancellation before
commit rolls back the import. The interface reports the current stage.

1. When `<data-root>/radar/interface.txt` contains one interface name, reads
   the passive neighbor cache for that interface. Otherwise, it loads the bundled
   synthetic `radar_home_lab.fixture`. No active probes are sent.
2. Upserts each device into the `devices` table — repeated imports are
   idempotent and do not create duplicate events.
3. Baseline handling:
   - **No baseline exists for this source** → creates one from the observed set and
     records `radar.baseline.created`.
   - **Inventory matches the latest baseline** → records an unchanged/diff
     event summarizing the comparison.
   - **Inventory differs** → records `radar.baseline.changed` with added,
     not-seen, and changed counts.

The fixture and each passive interface have separate baseline scopes and
device identities. Existing pre-v2 records and baselines remain historical;
they are not silently reused or deleted. A missing or empty passive cache
does not fall back to fixture data or change a baseline.

## Re-baseline acceptance

Drift is a signal, not an error — devices legitimately join and leave. When the
latest comparison reported drift, RADAR offers an explicit acceptance path:

- Within **90 seconds** of a `radar.baseline.changed` event, pressing `5`
  again deliberately replaces the baseline with the observed set
  (`radar.baseline.replaced`, source `user-rebaseline`).
- The on-screen hint says so: "press 5 within 90s to accept as new baseline".
- Acceptance requires the same source, baseline, and observed device values;
  a changed set requires a new review. Leaving the page or restarting clears
  the pending acceptance.

## Rows shown on the page

The selected source and recent persisted device records are shown. These
records are historical and may include observations from other sources.

## Data written

| Table | Written by |
| --- | --- |
| `devices` | upserted device records |
| `observations` | import observation rows |
| `baselines`, `baseline_devices` | baseline snapshots and membership |
| `events` | import, baseline, drift, and acceptance events |

## Interpreting results

- `N devices imported` — upsert count for the run.
- `baseline created` / `baseline unchanged` — snapshot state after import.
- `cache diff: +A not-seen R ~C` — additions, baseline entries not present in
  this cache observation, and changed entries. A missing cache entry is not
  proof that a device has left the network.

## Current limitations

- Passive observations use the Linux IPv4 neighbor cache; they are neither a
  complete network inventory nor an active scan. Live behavior has not been
  validated on Cardputer Zero hardware.
