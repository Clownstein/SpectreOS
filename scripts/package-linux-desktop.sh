#!/usr/bin/env bash
# Package the Linux desktop build as a portable extracted-directory artifact.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${1:-$ROOT/build/linux-x86-64}"
OUTPUT_DIR="${2:-$ROOT/dist/linux}"
CONFIGURATION="${CONFIGURATION:-Release}"
ARTIFACT_BASENAME="${ARTIFACT_BASENAME:-spectre-os-linux-x86_64}"

APP_BINARY="$BUILD_DIR/$CONFIGURATION/spectre_os"
DAEMON_BINARY="$BUILD_DIR/$CONFIGURATION/spectre-daemon"
test -x "$APP_BINARY"
test -x "$DAEMON_BINARY"
mkdir -p "$OUTPUT_DIR"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PKG="$TMP/$ARTIFACT_BASENAME"
mkdir -p "$PKG/bin" "$PKG/share/spectre_os" "$PKG/share/doc/spectre-os"

cp "$APP_BINARY" "$PKG/bin/spectre_os"
cp "$DAEMON_BINARY" "$PKG/bin/spectre-daemon"
for asset_dir in audio fonts images fixtures modules; do
    if [[ -d "$ROOT/assets/$asset_dir" ]]; then
        cp -a "$ROOT/assets/$asset_dir" "$PKG/share/spectre_os/"
    fi
done
cp "$ROOT/config/spectre-os.conf" "$PKG/share/spectre_os/spectre-os.conf.example"
cp "$ROOT/README.md" "$ROOT/LICENSE" "$PKG/share/doc/spectre-os/"
if [[ -d "$ROOT/docs" ]]; then
    cp -a "$ROOT/docs" "$PKG/share/doc/spectre-os/docs"
fi

cat > "$PKG/README-LINUX.txt" <<'EOFREADME'
SPECTRE OS Linux x86_64 desktop artifact

Run:
  ./bin/spectre_os

The helper daemon binary is bin/spectre-daemon. The application looks for
assets in share/spectre_os relative to this extracted directory. It is a
dynamically linked Ubuntu/Linux desktop build; if a library is missing,
inspect `ldd bin/spectre_os` and install the corresponding SDL2, fmt, PNG,
JPEG, FreeType, zlib, and SQLite runtime package for your distribution.

This artifact is a desktop simulation/testing build. CardputerZero device
features remain capability-gated and require physical hardware validation.
EOFREADME
chmod 755 "$PKG/bin/spectre_os" "$PKG/bin/spectre-daemon"

ARTIFACT="$OUTPUT_DIR/$ARTIFACT_BASENAME.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$TMP" -czf "$ARTIFACT" "$ARTIFACT_BASENAME"
(
    cd "$OUTPUT_DIR"
    sha256sum "$ARTIFACT_BASENAME.tar.gz" > "$ARTIFACT_BASENAME.tar.gz.sha256"
)
echo "Built $ARTIFACT"
