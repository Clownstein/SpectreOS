// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace spectre::core {

class CancellationToken;

struct FirmwareAnalysis {
    std::string path;
    std::string sha256;
    std::string format;
    std::string architecture;
    std::uint64_t size_bytes{0};
    double entropy_bits_per_byte{0.0};
    bool truncated{false};
    std::vector<std::string> printable_strings;
};

bool analyze_firmware_file(const std::string& path,
                           FirmwareAnalysis& result,
                           std::string& error,
                           const CancellationToken* cancellation = nullptr);
std::string firmware_analysis_summary(const FirmwareAnalysis& analysis);

} // namespace spectre::core
