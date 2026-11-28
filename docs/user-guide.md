# User Guide

SPECTRE OS is a keyboard-driven console. Everything here applies to both the
desktop simulation (SDL window) and the device build — hardware-gated features
are labeled when they differ.

## The shell

The app opens on a **home screen** showing nine modules:

| Module | What it does |
| --- | --- |
| RADAR | Network presence inventory, topology baselines, and drift detection |
| PACKET | Packet capture analysis — offline PCAP parsing and bounded live capture |
| TRUST | USB/peripheral inventory, hash anchors, and baseline diffing |
| FORENSIC | Evidence acquisition, integrity verification, and export bundles |
| INTEL | Offline advisory (CVE-style) cache, search, and asset correlation |
| LENS | Firmware static analysis and camera-assisted inspection (camera gated) |
| DECEPTION | Daemon-hosted decoy listeners and probe telemetry |
| LAB | Guided verification playbooks that check investigation progress |
| MODULES | Declarative module registry and mediated actions; sandboxed command execution on Linux after approval |

Each module opens a page showing recent **rows** — devices, packets, advisories,
playbook runs, or persisted events relevant to that module.

## Keyboard reference

The Cardputer keyboard maps to five navigation actions:

| Key | Home screen | Module page |
| --- | --- | --- |
| `4` / `ESC` | Hold to exit | Back to home |
| `5` / `LEFT` / `Z` | Previous module | **Primary action** — run the module's main workflow |
| `6` | Toggle dark/light theme | Toggle theme (persisted to your config) |
| `7` / `RIGHT` / `C` | Next module | Module status/details |
| `8` | Open module | Open/advance |

Template global shortcuts are preserved: help and screenshot keys where the
platform supports them.

> **Primary-action convention**: every "run the workflow" action is key `5`
> on a module page. Activity hints on screen say "Press 5" — the action is
> never on key `8` on module pages.

## Themes

Dark mode (Spectre console palette) is the default. Press `6` anywhere to
toggle to the light theme. The choice is written to your per-user config
(`dark_mode=yes|no`) and restored on next launch.

## Concepts

### Security events

Every workflow produces typed **security events**: module, severity
(info/low/medium/high), event type, timestamp, summary, and optional JSON
details. Events are published on the internal event bus and persisted to the
investigation database, so the activity you see on module pages is also the
timeline of your investigation.

### Cases and the timeline

The database always contains a `default` case. Case notes and event records
build an investigation timeline. CASE supports operator-authored cases,
notes, and open/closed status through bounded files under
`<data-root>/case/`; the selected case receives LENS, PACKET, and volatile
FORENSIC evidence. See [FORENSIC](modules/forensic.md) for the file formats,
transactions, and full data model.

### Fixtures vs live data

Every module ships with an **offline fixture** under `assets/fixtures/` so
the workflow can be exercised end-to-end without hardware or network access.
Where a live backend exists (Linux sysfs probes, AF_PACKET capture), it is
preferred automatically; rows and summaries say when fixture or simulated
data is in use. Nothing claims hardware telemetry it did not measure.

### Declarative modules

MODULES supports mediated declarative actions. Executable Python modules run
inside a Linux namespace sandbox after a content-bound three-press approval
sequence (request, approve, execute); other platforms refuse them. Select a
module and action through `modules/selected.txt`. See
[modules/modules.md](modules/modules.md) and
[module-sdk.md](module-sdk.md).

## The optional daemon

`spectre-daemon` is a separate background process that hosts the DECEPTION
decoy listener and a token-authenticated control plane. The foreground app
works fully without it; DECEPTION live telemetry requires it. See
[daemon.md](daemon.md).

## What SPECTRE does not do

SPECTRE is a defensive platform. It does not implement credential harvesting,
brute force, jamming, deauthentication, exploitation, covert persistence, or
execution of untrusted USB content. Use it only on networks, devices, and
captures you own or are explicitly authorized to inspect.
