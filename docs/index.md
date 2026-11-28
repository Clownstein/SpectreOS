# SPECTRE OS Documentation

SPECTRE OS is a defensive-security operations console for M5 Cardputer Zero: a
modular, evidence-oriented application for authorized network and device
investigations. These documents describe implemented behavior only;
hardware-gated features are explicitly marked as not validated on hardware.

## Reading order

**Operators** — install and use the application:

1. [Installation](installation.md) — desktop simulation and device package install
2. [User guide](user-guide.md) — shell, navigation, keys, events, cases
3. [Module guides](modules/) — per-module workflows and interpretation
4. [Configuration](configuration.md) — config files, data paths, precedence
5. [Troubleshooting](troubleshooting.md) — common problems and fixes

**Investigators** — work with collected evidence:

1. [Evidence and forensics](evidence-and-forensics.md) — database tables,
   export bundles, verification
2. [FORENSIC module guide](modules/forensic.md) — acquisition workflow
3. [ZClaw integration](zclaw-integration.md) — optional assistant notifications

**Developers and module authors**:

1. [Development](development.md) — builds, tests, cross-build, packaging
2. [Module SDK](module-sdk.md) — declarative module manifests and restricted
   execution
3. [Playbook authoring](playbooks.md) — LAB playbook format and checks
4. [Daemon](daemon.md) — `spectre-daemon` control protocol and deployment
5. [Security model](security-model.md) — trust boundaries and invariants

## Terminology

| Term | Meaning |
| --- | --- |
| Security event | Typed record (module, severity, type, timestamp, summary) persisted in the investigation database and surfaced on module pages. |
| Case | Investigation container; events, notes, and evidence items can be associated with a case. A `default` case always exists. |
| Baseline | A named snapshot of a device inventory used for drift comparison. |
| Evidence item | A registered artifact (file, capture, report) with SHA-256 digest and size recorded for integrity. |
| Export bundle | A directory containing all investigation tables as JSON, evidence payloads, and a hash-chained manifest that detects tampering. |
| Declarative module | A community module described by a `*.module.json` manifest and executed through the mediated module runtime. |
| Playbook | A text file of verification steps the LAB module executes against the investigation database. |
| Deception listener | A daemon-hosted decoy TCP listener whose connections become deception events. |
| Capability-gated | A feature that reports Missing/Simulated instead of pretending to work when hardware is unavailable. |

## Project layout quick map

| Path | Contents |
| --- | --- |
| `src/app/` | Application lifecycle, module actions and row providers, config |
| `src/core/` | Portable logic: events, database, analyzers, services, IPC |
| `src/platform/` | Hardware capability probes (sysfs, IIO, V4L2, LIRC, spidev) |
| `src/daemon/` | `spectre-daemon` deception listener and control plane |
| `src/model/`, `src/viewmodel/`, `src/view/` | MVVM state, actions, LVGL screens and widgets |
| `assets/fixtures/` | Offline fixtures for every module |
| `assets/modules/` | Bundled declarative module example |
| `tests/` | Host test suites plus `sandbox_harness.cpp`, the executable-module fail-closed regression gate |
