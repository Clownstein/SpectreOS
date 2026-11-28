# SPECTRE OS — agent reference

Defensive-security LVGL application for the M5 Cardputer Zero, derived from the CardputerZero template. C++17/CMake, MVVM around LVGL subjects, SQLite investigation database, optional `spectre-daemon` helper.

## Build and test (Windows host)

```powershell
powershell -ExecutionPolicy Bypass -File .\build-msvc.ps1 -Configuration Debug -RunTests
```

- Binaries land in `build/msvc/Debug/` (`spectre_os.exe`, `spectre-daemon.exe`).
- Test suites: `spectre_core_tests`, `spectre_model_tests`, `spectre_platform_tests`, `spectre_sandbox_fail_closed`, `spectre_config_tests`.
- aarch64 device build: `bash scripts/build-cp0-cross-docker.sh` (Docker), then `bash scripts/validate-release-package.sh`. If Docker is unavailable in WSL, use the validated project-local conda fallback documented in `docs/development.md`.

## Build and test (WSL/Linux desktop)

The `linux-x86-64` preset intentionally avoids hardcoded `/usr/bin` compiler paths. If the host has no system compiler, use the project-local Conda toolchain in `.tools/linux-toolchain`:

```bash
export PATH="$PWD/.tools/linux-toolchain/bin:$PATH"
export CMAKE_PREFIX_PATH="$PWD/.tools/linux-toolchain"
export LD_LIBRARY_PATH="$PWD/.tools/linux-toolchain/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cmake --preset linux-x86-64
cmake --build --preset linux-x86-64-dbg --parallel 2
ctest --test-dir build/linux-x86-64 -C Debug --output-on-failure
```

If `.tools/linux-toolchain` is absent, recreate it with `conda create -p .tools/linux-toolchain -c conda-forge cmake ninja cxx-compiler libpng libjpeg-turbo freetype sdl2 fmt zlib sqlite`.

## Recurring pitfalls — read before editing

1. **Newline corruption in scripted edits.** Python heredocs that patch C++ source routinely corrupt `'\n'`/`"\n"` literals into real newlines. After any scripted patch, inspect the diff and scan for multiline char literals. Prefer constructing escape sequences with `chr(92)` concatenation or verify with `git diff` before building.
2. **Windows socket exhaustion (error 10055)** is environmental on this host and intermittent. Socket-dependent tests probe loopback availability first and skip when the OS refuses allocation. Do not treat 10055 as a code regression; retry or verify with a trivial Python socket bind.
3. **Locked binaries.** Smoke-run `spectre_os.exe`/`spectre-daemon.exe` processes survive and cause LNK1168. Kill them (`Get-Process spectre* | Stop-Process -Force`) before rebuilding.
4. **Path translation.** Native Windows binaries cannot use MSYS `/tmp/...` paths. Generate temp dirs with Python's `tempfile` for end-to-end tests.
5. **Windows directory names** cannot contain `:` (use `iio-device0`, not `iio:device0`, in fixtures).

## Security invariants — do not weaken

- Declarative modules never get database write access; actions are mediated by `module_runtime`.
- Restricted Python execution requires: manifest validation, runtime canonical containment check, `process.execute_restricted` permission, persisted three-press user approval keyed to a combined SHA-256 of the manifest and script bytes, runtime re-hash verification before launch, exact-content verified script copying into the private jail, user/mount/network namespace isolation with a read-only chroot jail, rlimits, scrubbed environment, closed inherited fds, and process-group timeout enforcement.
- Approval and execution are deliberately separate key presses.
- Daemon control requires `AUTH <token>` prefix; token is 160-bit, owner-only file, constant-time compare.
- ZClaw notifications are opt-in, loopback-only, metadata-only; secrets are never logged or written to the investigation database.
- The investigation database is never deleted or truncated by any workflow.
- All SQL is parameterized; keep it that way.

## Architecture map

- `src/core/` — platform-independent logic: events, database (schema v16), pcap analyzer, live capture, module SDK, forensic export, trust/intel/lab services, ipc transport, zclaw client.
- `src/platform/` — hardware capability backends (sysfs/IIO/V4L2/LIRC/spidev probes). Desktop builds must never claim hardware.
- `src/daemon/` — background deception listener + control plane.
- `src/app/app.cpp` — primary actions and row providers per module page.
- `assets/fixtures/` — offline fixtures for every module; `assets/modules/` — bundled declarative module example.
