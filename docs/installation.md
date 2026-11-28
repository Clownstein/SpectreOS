# Installation

SPECTRE OS runs in two environments: a desktop simulation build for development,
and a Debian package (`.deb`) installed on the Cardputer Zero itself.

## Desktop simulation

### Windows (MSVC)

Prerequisites: Visual Studio Community 2026 (MSVC), CMake, Ninja. A
repository-local vcpkg checkout may exist under `.tools/vcpkg` and provides the
SDL2/SQLite/fmt dependencies.

```powershell
powershell -ExecutionPolicy Bypass -File .\build-msvc.ps1
```

Binaries land in `build/msvc/Debug/`:

- `spectre_os.exe` — the application (SDL window, keyboard-driven)
- `spectre-daemon.exe` — the optional daemon (TCP control on `127.0.0.1:44170`)

Run the app from the repository root so the relative `config/spectre-os.conf`
and `assets/` paths resolve:

```powershell
.\build\msvc\Debug\spectre_os.exe
```

### Linux desktop

```sh
sudo apt install -y build-essential cmake ninja-build libpng-dev libjpeg-dev \
  libfmt-dev libsdl2-dev libfreetype-dev zlib1g-dev libsqlite3-dev
cmake --preset linux-x86-64
cmake --build --preset linux-x86-64-dbg
ctest --test-dir build/linux-x86-64 -C Debug --output-on-failure
```

## Device installation

### Build the package

On a Windows host with Docker Desktop:

```sh
./scripts/build-cp0-cross-docker.sh
./scripts/validate-release-package.sh
```

This produces `dist/spectre-os_0.1.0_rev1_arm64.deb`. On native Linux with the
CardputerZero BSP sysroot provisioned, `cmake --workflow --preset
cp0-cross-package` performs the same steps.

### Install on the device

Copy the `.deb` to the Cardputer and install it:

```sh
sudo apt install ./spectre-os_0.1.0_rev1_arm64.deb
```

The package follows the APPLaunch layout:

| Installed path | Purpose |
| --- | --- |
| `/usr/share/APPLaunch/bin/spectre_os` | Foreground executable |
| `/etc/spectre-os.conf` | System default configuration |
| `/usr/share/APPLaunch/share/spectre_os/` | Runtime assets and fixtures |
| `/usr/share/APPLaunch/applications/spectre_os.desktop` | APPLaunch launcher entry (picked up by the app watcher, ~3 s) |
| `/usr/share/APPLaunch/share/images/spectre*.png` | Launcher icons |
| `/usr/libexec/spectre-daemon` | Optional background deception/control service — not auto-started |
| `/usr/share/doc/spectre_os/` | Documentation and licenses |

The foreground app is **not** a systemd service and does not run as root. The
daemon is installed but not started automatically; see
[daemon.md](daemon.md#running-it) for how to start it.

## First-run checklist

1. Launch SPECTRE OS from the APPLaunch launcher (or run `spectre_os` directly).
2. A startup event (`app.started`) is written to the investigation database.
3. Open any module with `8` and press `5` to run its primary action — on first
   run every module falls back to its bundled offline fixture so there is
   always real data to explore.
4. Optional: create `zclaw.conf` for assistant notifications
   ([zclaw-integration.md](zclaw-integration.md)).
5. Optional: start `spectre-daemon` for live deception telemetry
   ([daemon.md](daemon.md)).

## Configuration and data locations

Configuration is resolved in this order — the first match wins:

| Environment | Path |
| --- | --- |
| Development (repo root) | `config/spectre-os.conf` |
| Device system default | `/etc/spectre-os.conf` |
| Per-user override | `$XDG_CONFIG_HOME/spectre-os/spectre-os.conf`, or `~/.config/spectre-os/spectre-os.conf` |

Writes (for example the theme toggle on key `6`) always go to the per-user
config path.

Investigation data root:

| Platform | Path |
| --- | --- |
| Linux | `$XDG_DATA_HOME/spectre-os/`, or `~/.local/share/spectre-os/` |
| Windows | `%APPDATA%\spectre-os\` |

Contents of the data root:

| Entry | Contents |
| --- | --- |
| `investigation.db` | SQLite investigation database (schema v16) |
| `exports/` | Forensic export bundles, including `exports/captures/` for live packet captures |
| `playbooks/` | User-authored LAB playbooks (`*.playbook`) |
| `modules/` | User-installed declarative modules (`*.module.json` + payload files) |
| `control-token` | Daemon control shared secret (owner-read-only, 40 hex chars) |
| `zclaw.conf` | Optional ZClaw webhook integration settings |

## Upgrading and uninstalling

Installing a newer `.deb` replaces the binaries while leaving the per-user data
root untouched — investigations, baselines, approvals, and exports persist.
`apt remove spectre-os` removes the program but not the data root; nothing in
the application ever deletes the investigation database. Remove
`~/.local/share/spectre-os/` manually only if you intend to discard all
investigation data.

## Hardware validation status

No physical Cardputer Zero was available during development. Features that
require real hardware — live AF_PACKET capture, camera, IMU, IR, expansion
caps, power telemetry — are implemented behind capability probes and fixtures,
and are documented as **not validated on hardware** until tested on a device.
