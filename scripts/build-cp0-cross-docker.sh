#!/usr/bin/env bash
# Reproducible aarch64 release build and Debian package validation using Docker.
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then
    DOCKER_ROOT="$(cygpath -m "$ROOT")"
else
    DOCKER_ROOT="$ROOT"
fi
IMAGE="${SPECTRE_CROSS_IMAGE:-spectre-cp0-cross:local}"
CONFIGURATION="${CONFIGURATION:-Release}"

docker build -f "$DOCKER_ROOT/docker/cp0-cross.Dockerfile" -t "$IMAGE" "$DOCKER_ROOT"
docker run --rm \
    -v "$DOCKER_ROOT:/src" \
    -w /src \
    "$IMAGE" \
    bash -lc "set -euo pipefail; \
        cmake --preset cp0-cross || true; \
        ./scripts/provision-cross-sysroot.sh; \
        cmake --preset cp0-cross; \
        cmake --build --preset cp0-cross-rel --parallel 4; \
        cd build/cp0-cross; \
        cpack -C '$CONFIGURATION'; \
        file Release/spectre_os Release/spectre-daemon; \
        aarch64-linux-gnu-readelf -h Release/spectre_os | grep 'Machine:.*AArch64'; \
        aarch64-linux-gnu-readelf -h Release/spectre-daemon | grep 'Machine:.*AArch64'; \
        cd /src; \
        cmake -DPACKAGE_FILE=dist/spectre-os_0.1.0_rev1_arm64.deb -P .agents/skills/cardputerzero-package-release/scripts/validate_app_builder.cmake"

DEB="$ROOT/dist/spectre-os_0.1.0_rev1_arm64.deb"
test -f "$DEB"
echo "Built $DEB"
