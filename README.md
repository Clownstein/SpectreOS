# SPECTRE OS

<p align="center">
  <img src="assets/images/spectre.png" alt="SPECTRE OS logo" width="160">
</p>

SPECTRE OS is a defensive-security operations console for M5 Cardputer Zero. It is being built from the CardputerZero LVGL template as a modular, evidence-oriented application for authorized network and device investigations.

> Current status: functional desktop vertical slice with persisted events, fixture workflows, a local daemon/deception listener, and a validated aarch64 Debian artifact. Desktop output is simulation or fixture-backed unless explicitly described as a Linux sysfs probe. Hardware-backed features are capability-gated and are not claimed as validated until tested on physical CardputerZero hardware.

## Modules

The shell exposes nine defensive modules:

| Module | Purpose | Initial status |
| --- | --- | --- |
| RADAR | Network presence, topology, baselines, and authorized scan workflows | Offline fixture workflow with persisted topology/baseline diffs |
| LENS | Camera-assisted inspection and visual evidence workflows | Fixture-backed evidence registration; camera hardware-gated |
| INTEL | Offline CVE/asset intelligence and local enrichment | Offline advisory cache/import with correlation foundation |
| PACKET | Authorized packet capture/import and protocol analysis | Offline PCAP parser, endpoint/conversation/packet rows |
| TRUST | USB/peripheral trust and attachment inventory | Linux sysfs probe with offline fixture fallback |
| FORENSIC | Evidence acquisition, integrity, export, and case workflow | Hash-chained evidence export/verification foundation |
| DECEPTION | Defensive canaries/lures and daemon telemetry | Daemon-controlled decoy listener with probe telemetry |
| LAB | Offline analysis, fixtures, and guided response playbooks | Declarative playbook runner with persisted progress |
| MODULES | Community-module validation and execution boundary | Manifest validation, declarative actions, and sandboxed executable actions on Linux after content-bound approval |

SPECTRE OS does not implement credential harvesting, brute force, jamming, deauthentication, exploitation, covert persistence, or execution of untrusted USB content.

## Documentation

The full documentation set lives in [`docs/`](docs/index.md):

- **Operators**: [installation](docs/installation.md), [user guide](docs/user-guide.md), [configuration](docs/configuration.md), [troubleshooting](docs/troubleshooting.md), and a [per-module guide](docs/modules/) for each of the nine modules.
- **Investigators**: [evidence and forensics](docs/evidence-and-forensics.md) (database tables, export bundles, verification) and [ZClaw integration](docs/zclaw-integration.md).
- **Developers and module authors**: [development](docs/development.md), [module SDK](docs/module-sdk.md), [playbook format](docs/playbooks.md), [daemon protocol](docs/daemon.md), and the [security model](docs/security-model.md).

## Architecture

The project preserves the template's C++17/LVGL 9.5 MVVM structure:

- `src/model/` — durable application/page state and the module catalog.
- `src/viewmodel/` — user actions and LVGL observer subjects.
- `src/view/` — theme, screens, title/navigation widgets, and reusable LVGL widgets.
- `src/platform/` — input, screenshots, device status, and explicit hardware capability probes.
- `src/core/` — portable security-event model, event bus, worker cancellation, SQLite investigation database, and offline fixture parsers.
- `src/app/` — lifecycle, deferred screen switching, assets, configuration, and desktop/device display setup.
- `assets/fixtures/` — synthetic offline fixtures used by desktop development.
- `tests/` — core non-LVGL unit tests.

Important runtime contracts:

- Desktop simulation is labeled as such; host network or battery state is not presented as CardputerZero telemetry.
- Long-running scans and hardware work must run off the LVGL thread with cancellation.
- Security events use typed module/severity metadata and are persisted through the investigation database when available.
- SQLite uses WAL mode, serialized SQLite access, explicit migrations, prepared statements, and a single owning writer path in the foreground application.
- No database rows or database files are deleted as part of normal operation.

## Theme

The visual direction follows the SPECTRE brand board:

- Spectre Black `#0B0C12`
- Obsidian `#101820`
- Spectral Cyan `#00E5FF`
- Phantom Violet `#8B5CF6`

Dark mode is the default. The light theme remains available through the navigation bar key `6` and is persisted in the user configuration.

## Input

The template's five-key navigation contract is preserved:

| Key | Home | Module page |
| --- | --- | --- |
| `4` / `ESC` | Hold to exit | Back to home |
| `5` / `LEFT` / `Z` | Previous module | Primary action |
| `6` | Toggle theme | Toggle theme |
| `7` / `RIGHT` / `C` | Next module | Module status |
| `8` | Open module | Next module |

Global template shortcuts are retained where supported: help and screenshot keys.

## Configuration and data paths

Development default:

- `config/spectre-os.conf`

Installed device default:

- `/etc/spectre-os.conf`

Per-user configuration:

- `$XDG_CONFIG_HOME/spectre-os/spectre-os.conf`, or
- `~/.config/spectre-os/spectre-os.conf`

Per-user investigation data:

- `$XDG_DATA_HOME/spectre-os/investigation.db`, or
- `~/.local/share/spectre-os/investigation.db`

On Windows desktop builds the user data root is `%APPDATA%/spectre-os` when available.

## Build

The host used for current development has Visual Studio Community 2026 with MSVC, CMake 4.3.1-msvc1, and Ninja. A repository-local vcpkg checkout may exist under `.tools/vcpkg`; it is a build tool/dependency cache, not application source.

Windows MSVC configure, when vcpkg is present:

```powershell
$env:VCPKG_ROOT = "$PWD\.tools\vcpkg"
cmake --preset win32-msvc
cmake --build --preset win32-msvc-dbg
ctest --test-dir build/msvc -C Debug --output-on-failure
```

A helper script is included for the current host layout:

```powershell
powershell -ExecutionPolicy Bypass -File .\configure-msvc.ps1
```

Linux desktop dependencies are the template dependencies plus SQLite development files:

```sh
sudo apt install -y build-essential cmake ninja-build libpng-dev libjpeg-dev \
  libfmt-dev libsdl2-dev libfreetype-dev zlib1g-dev libsqlite3-dev
cmake --preset linux-x86-64
cmake --build --preset linux-x86-64-dbg
ctest --test-dir build/linux-x86-64 -C Debug --output-on-failure
```

CardputerZero cross-builds use the `cp0-cross` preset and BSP/sysroot contract. On Windows hosts with Docker Desktop, the reproducible build/package path is:

```sh
./scripts/build-cp0-cross-docker.sh
./scripts/validate-release-package.sh
```

The script builds the containerized aarch64 toolchain, provisions pinned arm64 SQLite development files into the cached BSP sysroot, compiles `spectre_os` and `spectre-daemon`, produces `dist/spectre-os_0.1.0_rev1_arm64.deb`, validates ELF architecture, and runs the app-builder/package validator. Native Linux users can use `cmake --workflow --preset cp0-cross-package` after satisfying the same sysroot contract. When Docker is unavailable, `scripts/build-cp0-cross-conda.sh` automates the validated non-Docker aarch64 fallback.

## Automated builds and downloads

The GitHub CI workflow builds the Linux x86_64 desktop application in Debug and Release, runs the full test suite in both configurations, packages a portable `spectre-os-linux-x86_64.tar.gz`, and cross-builds the CardputerZero ARM64 Debian package. Successful run artifacts are retained for 30 days in GitHub Actions. Tags matching `v*` additionally create or update a GitHub Release with the Linux tarball, ARM64 `.deb`, and SHA-256 sidecar files.

The x86_64 tarball is a desktop simulation/testing build, not a device package. The ARM64 package is cross-built and structurally validated, but physical CardputerZero validation remains a release gate.

## Packaging contract

The foreground application is not a root systemd service. The intended APPLaunch installation layout is:

| Installed path | Purpose |
| --- | --- |
| `/usr/share/APPLaunch/bin/spectre_os` | Foreground executable |
| `/etc/spectre-os.conf` | System default configuration |
| `/usr/share/APPLaunch/share/spectre_os/` | Runtime assets and fixtures |
| `/usr/share/APPLaunch/applications/spectre_os.desktop` | APPLaunch entry |
| `/usr/share/APPLaunch/share/images/spectre*.png` | Launcher icons |
| `/usr/libexec/spectre-daemon` | Optional local background event/listener service |
| `/usr/share/doc/spectre_os/` | Documentation/licenses |

`APP_INSTALL_SYSTEMD_SERVICE` defaults to `OFF`; the package does not install a root systemd service. `spectre-daemon` is installed as a least-privilege-capable executable but is not auto-started by the current package. `background_service` is declared because the daemon workflow ships.

## Release metadata blockers

`app-builder.json` has the application identity, author, categories, permissions, icon, development screenshot paths, and `source_repo` configured to this GitHub repository. `share_code` intentionally remains a placeholder until the store allocates the four-character code; `scripts/validate-release-package.sh` correctly fails while it is unallocated. Store upload also requires real-device screenshots/video and physical validation. Package validation and physical-device acceptance are release gates.

## ZClaw assistant notifications (opt-in)

SPECTRE can send terse, metadata-only notifications to the preinstalled CardputerZero ZClaw/ZeroClaw assistant through its documented local fallback webhook. Integration is **disabled by default** and requires you to create `zclaw.conf` in the SPECTRE user data directory:

```ini
# <user-data>/spectre-os/zclaw.conf
enabled=true
host=127.0.0.1
port=42617
secret=<your ZeroClaw webhook secret>
```

Rules enforced by the client:

- loopback hosts only (`127.0.0.1`/`localhost`); any other host is rejected before connecting;
- notifications are sent only after your explicit action (for example an INTEL cache update or FORENSIC export);
- content is limited to short metadata summaries — never evidence, case details, or file contents;
- the secret is read at runtime and is never logged or written to the investigation database;
- messages use the documented fallback contract: `POST /webhook` with `{"type":"message","content":"..."}` and the `X-Webhook-Secret` header.

Delete the file or set `enabled=false` to disable. SPECTRE never manages the ZClaw service itself.


## Defensive-use boundary

Use SPECTRE OS only on networks, devices, captures, and systems you own or are explicitly authorized to inspect. Passive visibility can still be sensitive: captures, device inventories, screenshots, and investigation databases should be treated as confidential evidence.
