#!/usr/bin/env bash
# Populate the downloaded CardputerZero BSP sysroot with pinned arm64 SQLite
# development files needed by the SPECTRE investigation database.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYSROOT="${CM0_SDK_ROOT:-$ROOT/.cache/sdk_bsp-src}"
if [[ ! -d "$SYSROOT/usr" ]]; then
    echo "sysroot missing: $SYSROOT" >&2
    echo "run the cp0-cross CMake configure once so it downloads sdk_bsp.tar.gz" >&2
    exit 2
fi

SQLITE_SO="$SYSROOT/usr/lib/aarch64-linux-gnu/libsqlite3.so"
SQLITE_SO0="$SYSROOT/usr/lib/aarch64-linux-gnu/libsqlite3.so.0"

sqlite_dev_ready() {
    local resolved
    resolved="$(readlink -f "$SQLITE_SO" 2>/dev/null || true)"
    [[ -f "$SYSROOT/usr/include/sqlite3.h" && -n "$resolved" && -s "$resolved" ]]
}

# Archives extracted on Windows can turn symlinks into zero-length regular
# files. Remove only those empty linker artifacts so extraction can recreate
# the real symlinks; never remove populated sysroot content.
for path in "$SQLITE_SO" "$SQLITE_SO0"; do
    if [[ -f "$path" && ! -L "$path" && ! -s "$path" ]]; then
        rm -f "$path"
    fi
done

if sqlite_dev_ready; then
    echo "SQLite arm64 development files already present"
    exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
RUNTIME_URL='http://deb.debian.org/debian/pool/main/s/sqlite3/libsqlite3-0_3.40.1-2%2bdeb12u2_arm64.deb'
DEV_URL='http://deb.debian.org/debian/pool/main/s/sqlite3/libsqlite3-dev_3.40.1-2%2bdeb12u2_arm64.deb'
RUNTIME_SHA256='a690f7f2aa6435bd1fd7cbbd2216acb9acbb8c48c9721f2c195766375439eb13'
DEV_SHA256='cca1f981b5c4aedd7468478ebf538d8cb3465a3bad37710f8a85d661e1d046bf'

wget -q "$RUNTIME_URL" -O "$TMP/libsqlite3-0.deb"
wget -q "$DEV_URL" -O "$TMP/libsqlite3-dev.deb"
echo "$RUNTIME_SHA256  $TMP/libsqlite3-0.deb" | sha256sum -c -
echo "$DEV_SHA256  $TMP/libsqlite3-dev.deb" | sha256sum -c -
dpkg-deb -x "$TMP/libsqlite3-0.deb" "$SYSROOT"
dpkg-deb -x "$TMP/libsqlite3-dev.deb" "$SYSROOT"

test -f "$SYSROOT/usr/include/sqlite3.h"
sqlite_dev_ready
echo "SQLite arm64 development files provisioned in $SYSROOT"
