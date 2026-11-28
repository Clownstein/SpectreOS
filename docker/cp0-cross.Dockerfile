FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        file \
        git \
        g++-aarch64-linux-gnu \
        gcc-aarch64-linux-gnu \
        ninja-build \
        python3 \
        tar \
        wget \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

ARG CMAKE_VERSION=3.31.8
RUN wget --progress=dot:giga --retry-connrefused --tries=5 --timeout=30 --https-only \
        "https://github.com/Kitware/CMake/releases/download/v${CMAKE_VERSION}/cmake-${CMAKE_VERSION}-SHA-256.txt" \
        -O /tmp/cmake-sha256.txt \
    && wget --progress=dot:giga --retry-connrefused --tries=5 --timeout=30 --https-only \
        "https://github.com/Kitware/CMake/releases/download/v${CMAKE_VERSION}/cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz" \
        -O "/tmp/cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz" \
    && grep " cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz$" /tmp/cmake-sha256.txt > /tmp/cmake-archive.sha256 \
    && (cd /tmp && sha256sum -c cmake-archive.sha256) \
    && tar -xzf "/tmp/cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz" -C /opt \
    && ln -s "/opt/cmake-${CMAKE_VERSION}-linux-x86_64/bin/cmake" /usr/local/bin/cmake \
    && ln -s "/opt/cmake-${CMAKE_VERSION}-linux-x86_64/bin/ctest" /usr/local/bin/ctest \
    && ln -s "/opt/cmake-${CMAKE_VERSION}-linux-x86_64/bin/cpack" /usr/local/bin/cpack \
    && rm "/tmp/cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz"

WORKDIR /src
