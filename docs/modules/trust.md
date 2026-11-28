# TRUST

USB inventory and file-hash anchor verification.

## What it does

- Inventories attached USB devices from the Linux sysfs tree, or explicitly
  uses the bundled synthetic fixture.
- Persists device records (vendor/product ids, manufacturer, product, class,
  first/last seen) in the `usb_devices` table.
- Emits events when the inventory changes.
- Verifies a file-hash anchor: a file whose expected SHA-256 is recorded and
  re-verified, surfacing integrity status on the timeline.

## Primary action (press `5`)

1. Selects live USB inventory on device or the synthetic fixture on desktop.
   To override this, create `<data-root>/trust/usb-mode.txt` containing exactly
   `live` or `fixture`. A failed live probe is reported and never replaced with
   synthetic data. A successful empty probe is reported as zero observations.
2. Validates descriptors and commits the inventory, observations, and events
   together. Fixture and live identities are scoped separately; older records
   remain historical.
3. To verify a local file, put its absolute path on one line in
   `<data-root>/trust/anchor-path.txt`. Without a selection, fixture mode uses
   the bundled synthetic anchor; live mode skips file verification.
4. The result compares the current observation with the latest baseline for
   that source. On the first observation or a change, press `5` again within
   90 seconds to accept the same inventory as a new baseline. A changed
   inventory or source requires another review. `not-seen` means absent from
   this successful probe; it does not prove a device was removed.

The first file check records the expected digest. Later checks compare with
that original digest: changed or missing files do not replace the anchor.
Older versions could replace an anchor after detecting a change. Existing
anchors retain their currently stored digest; compare it with independent
trusted evidence before relying on it.
Regular files up to 64 MiB are hashed; a final symbolic link is refused.
Each check records an event. TRUST runs on
a worker; press `5` while it is running to request cancellation. If inventory
has already committed, cancellation is reported before the anchor step.

## Rows shown on the page

The selected source and recent persisted USB records, labeled live, fixture,
or legacy. Records are historical; they do not imply current attachment.

## Data written

| Table | Written by |
| --- | --- |
| `usb_devices` | upserted USB device records |
| `usb_baselines`, `usb_baseline_devices` | immutable source-scoped snapshots |
| `file_anchors` | registered file-hash anchors and verification status |
| `events` | import, change, and anchor-verification events |

## Interpreting results

- `TRUST live USB: N observed` — kernel enumeration
  (Linux only).
- `TRUST synthetic fixture: N observed` — simulated data in use; the label is
  deliberate so fixture output is never mistaken for hardware truth.
- `no new events` — this observation did not add a new snapshot or descriptor event.
- `file anchor verified` / a failure status — integrity of the anchored file.

## Limitations

- The sysfs probe enumerates USB topology only; it does not inspect device
  contents and never executes anything from an attached device.
- USB identity metadata is not proof that a device is trustworthy. A device
  missing from one observation may have been missed during enumeration.
- Behavior is unvalidated on physical CardputerZero hardware.
