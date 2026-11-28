// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <chrono>
#include <string>
#include <vector>

namespace spectre::core {
class CancellationToken;

struct CapturedPacket {
    std::vector<std::uint8_t> bytes;
    std::uint64_t timestamp_ms = 0;
    std::uint32_t original_length = 0;
};

struct LiveCaptureOptions {
    std::string interface_name;
    unsigned timeout_ms = 3000;
    std::size_t max_packets = 64;
    std::size_t max_packet_bytes = 1600;
    const CancellationToken* cancellation = nullptr;
};

// A capture is never implicitly bound to every interface.
bool valid_capture_interface_name(const std::string& name);
bool load_capture_interface_file(const std::string& path, std::string& name, std::string& error);

class CaptureConfirmation {
public:
    // First request arms the selected interface; a second request within 30s
    // consumes the approval. Changing selection requires a fresh confirmation.
    bool confirm(const std::string& interface_name, std::chrono::steady_clock::time_point now);
    void reset();
private:
    std::string pending_;
    std::chrono::steady_clock::time_point deadline_{};
};

struct LiveCaptureResult {
    std::vector<CapturedPacket> packets;
    std::string backend;
    std::string error;
};

// Probes whether live capture is possible in principle on this host.
// The result is honest about privilege and platform limitations and never
// claims availability based on compilation target alone.
std::string live_capture_capability_summary();

// Builds a classic little-endian pcap byte stream (Ethernet link type)
// from captured packets. Platform-independent and deterministic.
std::vector<std::uint8_t> build_pcap_file_bytes(const std::vector<CapturedPacket>& packets);

// Captures packets passively using a Linux AF_PACKET raw socket. Requires
// root or CAP_NET_RAW; the function fails honestly otherwise. On non-Linux
// platforms it always reports unsupported. Capture is bounded by timeout,
// packet count, and per-packet byte limits.
LiveCaptureResult capture_live_packets(const LiveCaptureOptions& options);

} // namespace spectre::core
