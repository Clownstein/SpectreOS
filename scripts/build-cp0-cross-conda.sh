#!/usr/bin/env bash
# Non-Docker aarch64 cross-build fallback using the pinned conda GCC toolchain.
# The Docker build remains the canonical release path when it is usable.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${CP0_BUILD_DIR:-$ROOT/build/cp0-cross-ci}"
CONFIGURATION="${CONFIGURATION:-Release}"
TOOLCHAIN="$ROOT/.tools/cp0-cross-toolchain"
TOOLCHAIN_BIN="$ROOT/.tools/cp0-cross-bin"
SYSROOT="$ROOT/.cache/sdk_bsp-src"
DEB="${CP0_DEB:-$ROOT/dist/spectre-os_0.1.0_rev1_arm64.deb}"

if ! command -v conda >/dev/null 2>&1; then
    echo "conda is required for the non-Docker aarch64 fallback" >&2
    exit 2
fi
if ! command -v cmake >/dev/null 2>&1; then
    echo "cmake 3.31 or newer is required" >&2
    exit 2
fi

if [[ ! -x "$TOOLCHAIN/bin/aarch64-conda-linux-gnu-g++" ]]; then
    conda create -y -p "$TOOLCHAIN" -c conda-forge gxx_linux-aarch64=14.3.0
fi
mkdir -p "$TOOLCHAIN_BIN"
for tool in gcc g++ cc c++ ar ranlib strip readelf objcopy objdump nm ld; do
    if [[ -e "$TOOLCHAIN/bin/aarch64-conda-linux-gnu-$tool" ]]; then
        ln -sf "../cp0-cross-toolchain/bin/aarch64-conda-linux-gnu-$tool" \
            "$TOOLCHAIN_BIN/aarch64-linux-gnu-$tool"
    fi
done
export PATH="$TOOLCHAIN_BIN:$PATH"

configure_cross() {
    cmake -S "$ROOT" -B "$BUILD_DIR" -G 'Ninja Multi-Config' \
        -DCMAKE_TOOLCHAIN_FILE="$ROOT/cmake/toolchains/cp0-aarch64-linux-gnu.cmake" \
        -DCM0_SDK_ROOT="$SYSROOT" \
        -DCMAKE_SYSROOT="$SYSROOT" \
        -DCM0_ALLOW_FETCH_DEPS=ON \
        -DCMAKE_CONFIGURATION_TYPES='Debug;Release' \
        -DFETCHCONTENT_BASE_DIR="$ROOT/.cache/cp0-deps" \
        -DCMAKE_INSTALL_PREFIX="$BUILD_DIR/install" \
        -DUSE_DESKTOP=OFF \
        -DAPP_USE_DRM=OFF \
        -DCMAKE_C_FLAGS="-I$SYSROOT/usr/include/aarch64-linux-gnu" \
        -DCMAKE_CXX_FLAGS="-I$SYSROOT/usr/include/aarch64-linux-gnu"
}

if [[ ! -f "$SYSROOT/usr/include/sqlite3.h" ]]; then
    configure_cross || true
fi
bash "$ROOT/scripts/provision-cross-sysroot.sh"
configure_cross
cmake --build "$BUILD_DIR" --config "$CONFIGURATION" --parallel "${CP0_BUILD_PARALLEL:-4}"
(
    cd "$BUILD_DIR"
    cpack -C "$CONFIGURATION"
)

test -f "$DEB"
file "$BUILD_DIR/$CONFIGURATION/spectre_os" "$BUILD_DIR/$CONFIGURATION/spectre-daemon"
aarch64-linux-gnu-readelf -h "$BUILD_DIR/$CONFIGURATION/spectre_os" | grep 'Machine:.*AArch64'
aarch64-linux-gnu-readelf -h "$BUILD_DIR/$CONFIGURATION/spectre-daemon" | grep 'Machine:.*AArch64'
dpkg-deb -f "$DEB" Package Version Architecture Maintainer Depends
sha256sum "$DEB" > "$DEB.sha256"

if [[ "${SPECTRE_VALIDATE_STORE_MANIFEST:-1}" != "0" ]]; then
    cmake -DPACKAGE_FILE="$DEB" \
        -P "$ROOT/.agents/skills/cardputerzero-package-release/scripts/validate_app_builder.cmake"
else
    echo "Skipping store manifest validation because SPECTRE_VALIDATE_STORE_MANIFEST=0"
fi

echo "Built $DEB"
