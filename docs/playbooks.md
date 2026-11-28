# Playbooks

Playbooks are declarative, read-only verification scripts run by the LAB
module. The full format, check reference, and authoring guide live in
[`modules/lab.md`](modules/lab.md); this page summarizes the contract.

## Format at a glance

```text
id=my-playbook            # required (or playbook_id=)
name=My Playbook          # required
description=…             # optional

step
id=step-id                # required
title=Human title         # required
check=events_present      # required — one of the check kinds below
hint=What to do on fail   # optional
end
```

- `key=value` lines, `#` comments, `step`/`end` delimiters.
- Parse errors report a line number (nested step, `end` without `step`,
  missing fields, non-`key=value` line, unterminated step).

## Check kinds (all read-only database probes)

`events_present`, `devices_present`, `baseline_present`,
`usb_devices_present`, `advisories_present`, `evidence_items_present`

## Discovery order

`playbooks/` under the data root first, then bundled
`assets/fixtures/*.playbook`. Same-id user playbooks shadow bundled ones.

## Guarantees

- Checks can never execute commands, touch files, or write the database.
- Every run persists a `playbook_runs` row (status `passed`/`failed`,
  steps passed/total) which appears in forensic exports.
- A failing step does not stop the run; the run status reflects the total.
