# LAB

Structured verification playbooks — repeatable check sequences whose results
are persisted to the timeline.

## What it does

- Loads `*.playbook` files defining named steps with typed checks.
- Runs each step's check against the investigation database and records
  pass/fail per step plus an overall run status.
- Persists run history in `playbook_runs` (run id, playbook id, steps
  passed/total, status, timestamps).

## Primary action (press `5`)

1. Uses the user playbook named in `playbooks/selected.txt`, or the only user
   playbook if exactly one exists. With multiple user playbooks, selection is
   required. With none, the bundled synthetic playbook is used.
2. Executes the playbook's steps in order.
3. Atomically persists the run, each step's result, and a timeline event with
   the playbook SHA-256; reports `N/M steps passed` and the status (`passed`
   only when every step passes). The worker reports progress and supports
   cancellation before commit.

## Playbook format

Line-oriented `key=value` text with `step`/`end` blocks:

```text
# Defensive offline validation playbook. It executes no arbitrary commands.
id=verify-home-lab
name=Verify Home Lab
description=Checks that the offline investigation workflow persisted its data.

step
id=timeline-events
title=Timeline contains investigation events
check=events_present
hint=Start the app and run at least one module action.
end

step
id=radar-baseline
title=RADAR baseline exists
check=baseline_present
hint=Run the RADAR fixture action once to create a baseline.
end
```

Top-level keys: `id` (or `playbook_id`), `name`, `description`. Each step
requires `id`, `title`, and `check`; `hint` is shown when a step fails.
Malformed files, duplicate IDs or fields, unknown fields and oversized input
are rejected. Inputs are limited to 256 KiB, 256 steps and 4,096 bytes per line.

## Check kinds

All checks are read-only database probes — a playbook can never execute
commands or modify state:

| Check | Passes when |
| --- | --- |
| `events_present` | the timeline has ≥1 event |
| `devices_present` | RADAR has ≥1 persisted device |
| `baseline_present` | ≥1 RADAR baseline exists |
| `usb_devices_present` | TRUST has ≥1 persisted USB device |
| `advisories_present` | INTEL has ≥1 cached advisory |
| `evidence_items_present` | ≥1 evidence item is registered |

An unknown check name fails the step with `unknown check: <name>`.

## Rows shown on the page

Recent playbook runs and individual results from the latest run. The screen
has limited space; the full results are retained in the database export.

## Writing your own playbooks

Drop `*.playbook` files in `playbooks/` under the data root
(`~/.local/share/spectre-os/playbooks/` on Linux). If there is more than one,
write the chosen filename on one line in `playbooks/selected.txt`. The bundled
`lab_verify_home_lab.playbook` is a working reference that validates the
whole offline workflow.

## Limitations

- Checks verify *presence* of persisted data only; there are no numeric
  thresholds or free-form predicates.
- Run history is append-only; there is no delete affordance.
