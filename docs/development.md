# Development

Contributor guide: layout, architecture, build/test workflows, and
conventions.

## Repository layout

```text
src/
  app/          LVGL application — primary actions and row providers per page
  core/         platform-independent logic (see below)
  platform/     hardware capability backends (sysfs/IIO/V4L2/LIRC/spidev probes)
  daemon/       spectre-daemon: deception listeners + authenticated control plane
  viewmodel/    MVVM view-models exposing LVGL subjects
  ui/           LVGL screens/widgets
assets/
  fixtures/     offline fixtures for every module (pcap, advisories, usb, …)
  modules/      bundled declarative module example
  images/       bundled images
tests/          host suites + sandbox fail-closed regression harness
scripts/        build/packaging/validation scripts
docs/           this documentation tree
```

## Architecture

- **MVVM over LVGL subjects**: UI binds to reactive subjects on view-models;
  the view layer never owns or queries the database directly. Rows reach the
  screen via `BaseViewModel` row providers.
- **Core services** in `src/core/` are platform-independent: investigation
  database (schema v16), security events/EventBus, PCAP analyzer, live
  capture, module SDK + restricted process launcher, forensic export,
  trust/intel/lab services, IPC transport, ZClaw client.
- **Honest capability gating**: `src/platform/` probes real hardware; desktop
  builds must never claim hardware they don't have — fixtures are labeled
  "simulated" rather than presented as real.
- **Events are the spine**: every module persists timestamped
  `SecurityEvent`s; the timeline and all rows derive from them.

## Build & test (Windows host)

```powershell
powershell -ExecutionPolicy Bypass -File .\build-msvc.ps1 -Configuration Debug -RunTests
```

- Binaries: `build/msvc/Debug/spectre_os.exe`, `spectre-daemon.exe`.
- Suites: `spectre_core_tests`, `spectre_model_tests`, `spectre_platform_tests`,
  `spectre_sandbox_fail_closed`, `spectre_config_tests`.

## Build & test (WSL/Linux desktop)

The `linux-x86-64` preset intentionally uses the active toolchain rather than
hardcoded `/usr/bin` compiler paths. If the host has no system compiler, use
the project-local Conda toolchain described in `AGENTS.md`, then:

```bash
export PATH="$PWD/.tools/linux-toolchain/bin:$PATH"
export CMAKE_PREFIX_PATH="$PWD/.tools/linux-toolchain"
export LD_LIBRARY_PATH="$PWD/.tools/linux-toolchain/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cmake --preset linux-x86-64
cmake --build --preset linux-x86-64-dbg --parallel 2
ctest --test-dir build/linux-x86-64 -C Debug --output-on-failure
```

### Device build (aarch64)

```bash
bash scripts/build-cp0-cross-docker.sh      # Docker cross-build → ELF aarch64
bash scripts/validate-release-package.sh    # validates the .deb artifact
```

Produces `dist/spectre-os_<ver>_arm64.deb`.

If Docker is unavailable on a Linux/WSL host, a local fallback cross-build was
validated with a project-local conda toolchain. This is a fallback, not the
canonical release path. `scripts/build-cp0-cross-conda.sh` automates the same
steps and is also used by the GitHub ARM64 artifact workflow. The manual
commands are:

```bash
conda create -y -p .tools/cp0-cross-toolchain -c conda-forge gxx_linux-aarch64=14.3.0
mkdir -p .tools/cp0-cross-bin
for tool in gcc g++ cc c++ ar ranlib strip readelf objcopy objdump nm ld; do
    test ! -e ".tools/cp0-cross-toolchain/bin/aarch64-conda-linux-gnu-$tool" ||
        ln -sf "../cp0-cross-toolchain/bin/aarch64-conda-linux-gnu-$tool" \
            ".tools/cp0-cross-bin/aarch64-linux-gnu-$tool"
done
bash scripts/provision-cross-sysroot.sh

export PATH="$PWD/.tools/cp0-cross-bin:$PWD/.tools/linux-toolchain/bin:$PATH"
SYS="$PWD/.cache/sdk_bsp-src"
cmake -S . -B build/cp0-cross-wsl -G 'Ninja Multi-Config' \
    -DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/toolchains/cp0-aarch64-linux-gnu.cmake" \
    -DCM0_SDK_ROOT="$SYS" -DCMAKE_SYSROOT="$SYS" -DCM0_ALLOW_FETCH_DEPS=ON \
    -DCMAKE_CONFIGURATION_TYPES='Debug;Release' \
    -DFETCHCONTENT_BASE_DIR="$PWD/.cache/cp0-deps" \
    -DCMAKE_INSTALL_PREFIX="$PWD/build/cp0-cross-wsl/install" \
    -DUSE_DESKTOP=OFF -DAPP_USE_DRM=OFF \
    -DCMAKE_C_FLAGS="-I$SYS/usr/include/aarch64-linux-gnu" \
    -DCMAKE_CXX_FLAGS="-I$SYS/usr/include/aarch64-linux-gnu"
cmake --build build/cp0-cross-wsl --config Release --parallel 4
(cd build/cp0-cross-wsl && cpack -C Release)
```

The extra multiarch include flags are needed because the conda compiler does
not carry Debian's built-in multiarch include configuration. Verify the output
with `file`, `aarch64-linux-gnu-readelf -h`, `dpkg-deb -f`, and `dpkg-deb -c`
against the expected ARM64 package layout.

### Linux sandbox harness

`tests/sandbox_harness.cpp` is wired into CMake/ctest as
`spectre_sandbox_fail_closed` and checks that an invalid restricted request
never launches on any platform. On real Linux/WSL it also runs functional
isolation checks as an unprivileged user: jail working directory, host `/etc`
invisibility, network isolation, pipe-held grandchild timeout enforcement,
and closed stdout/stderr timeout enforcement. Under AddressSanitizer the
functional namespace cases are skipped because ASan cannot mmap inside the
jail; fail-closed coverage still runs.

## Conventions

- **Parameterize all SQL** — no string-built statements; keep it that way.
- **Bounded everything**: parsers cap input sizes, recursion depth, table
  sizes, and captured output. Surface truncation explicitly.
- **Fail closed**: rlimit/userns/containment failures refuse to run, never
  degrade to unprotected execution.
- **No `system()`/`popen`** anywhere; process execution goes through the
  restricted launcher.
- Follow existing error style: `bool` + `std::string& error` propagation.

## Known host quirks (see AGENTS.md)

- Scripted patches corrupt `\n` literals — verify diffs, build before commit.
- Windows socket exhaustion (10055) is environmental; tests probe-and-skip.
- Kill `spectre*.exe` before rebuilds (LNK1168).

## Where to start for common tasks

| Task | Entry point |
| --- | --- |
| New module page | `src/app/app.cpp` action + row provider, `src/viewmodel/`, `src/ui/` |
| New persisted data | schema bump in `investigation_database.*` + core service |
| New hardware probe | `src/platform/` backend, gated by capability query |
| New module action kind | manifest parser + `module_runtime` validation |
| Daemon command | dispatch in `src/daemon/main.cpp` + client in `ipc_transport` |
