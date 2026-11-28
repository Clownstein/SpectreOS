#!/usr/bin/env bash
# Validate the local Debian artifact and report store metadata blockers.
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then
    DOCKER_ROOT="$(cygpath -m "$ROOT")"
else
    DOCKER_ROOT="$ROOT"
fi
DEB_PATH="${1:-dist/spectre-os_0.1.0_rev1_arm64.deb}"

if ! grep -Eq '"share_code"[[:space:]]*:[[:space:]]*"[A-Z0-9]{4}"' "$ROOT/app-builder.json" ||
   ! grep -Eq '"source_repo"[[:space:]]*:[[:space:]]*"[^"]+"' "$ROOT/app-builder.json"; then
    echo "release blocked: app-builder.json is missing a four-character share_code or source_repo" >&2
    exit 1
fi
if grep -Eiq '"(share_code|source_repo)"[[:space:]]*:[[:space:]]*(""|"[^"]*(TODO|placeholder)[^"]*")' "$ROOT/app-builder.json"; then
    echo "release blocked: app-builder.json needs maintainer-provided share_code and source_repo values" >&2
    exit 1
fi

docker run --rm -v "$DOCKER_ROOT:/src" -w /src debian:bookworm-slim bash -lc '
set -euo pipefail
DEB="'"$DEB_PATH"'"
test -f "$DEB"
test "$(dpkg-deb -f "$DEB" Architecture)" = arm64
dpkg-deb -f "$DEB" Version | grep -q "^0.1.0"
if dpkg-deb -f "$DEB" Maintainer | grep -qi "TODO\|M5Stack"; then
    echo "maintainer placeholder remains" >&2
    exit 1
fi
rm -rf /tmp/spectre-release-check
mkdir -p /tmp/spectre-release-check
dpkg-deb -x "$DEB" /tmp/spectre-release-check
test -x /tmp/spectre-release-check/usr/share/APPLaunch/bin/spectre_os
test -x /tmp/spectre-release-check/usr/libexec/spectre-daemon
test -f /tmp/spectre-release-check/usr/share/APPLaunch/applications/spectre_os.desktop
grep -q "^Exec=/usr/share/APPLaunch/bin/spectre_os$" /tmp/spectre-release-check/usr/share/APPLaunch/applications/spectre_os.desktop
test -f /tmp/spectre-release-check/usr/share/APPLaunch/share/images/spectre.png
test -f /tmp/spectre-release-check/usr/share/APPLaunch/share/spectre_os/fixtures/radar_home_lab.fixture
if find /tmp/spectre-release-check -path "*systemd*" -type f | grep -q .; then
    echo "unexpected systemd service packaged" >&2
    exit 1
fi
echo "Debian artifact validation passed: $DEB"
'
