// SPDX-License-Identifier: MIT
#include "firmware_analysis.h"
#include "confined_file.h"
#include "worker.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <filesystem>
#include <iomanip>
#include <sstream>

namespace spectre::core {
namespace {

constexpr std::size_t kAnalysisWindow = 1024 * 1024;
constexpr std::size_t kMaxStrings = 16;
constexpr std::size_t kMinStringLength = 4;
constexpr std::size_t kMaxStringLength = 80;

std::string detect_format(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() >= 4 && bytes[0] == 0x7f && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F') return "ELF";
    if (bytes.size() >= 4 && bytes[0] == 0x27 && bytes[1] == 0x05 && bytes[2] == 0x19 && bytes[3] == 0x56) return "U-Boot uImage";
    if (bytes.size() >= 4 && bytes[0] == 'U' && bytes[1] == 'B' && bytes[2] == 'I' && bytes[3] == '#') return "UBI";
    if (bytes.size() >= 4 && bytes[0] == 'h' && bytes[1] == 's' && bytes[2] == 'q' && bytes[3] == 's') return "SquashFS";
    if (bytes.size() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b) return "gzip";
    if (bytes.size() >= 2 && bytes[0] == 'P' && bytes[1] == 'K') return "ZIP";
    if (bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z') return "PE/MZ";
    return "unknown/raw";
}

std::string detect_architecture(const std::vector<std::uint8_t>& bytes) {
    if (detect_format(bytes) != "ELF" || bytes.size() < 20) return "";
    const auto elf_class = bytes[4];
    const auto byte_order = bytes[5];
    if ((elf_class != 1 && elf_class != 2) || (byte_order != 1 && byte_order != 2)) return "invalid-elf-header";
    const auto machine = byte_order == 1
        ? static_cast<std::uint16_t>(bytes[18] | (bytes[19] << 8U))
        : static_cast<std::uint16_t>((bytes[18] << 8U) | bytes[19]);
    if ((machine == 3 || machine == 40) && elf_class != 1) return "inconsistent-elf-class";
    if ((machine == 62 || machine == 183) && elf_class != 2) return "inconsistent-elf-class";
    if (machine == 3) return "x86";
    if (machine == 62) return "x86_64";
    if (machine == 40) return "ARM";
    if (machine == 183) return "aarch64";
    if (machine == 243) return elf_class == 1 ? "riscv32" : "riscv64";
    return "elf-machine-" + std::to_string(machine);
}

double entropy_bits_per_byte(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty()) return 0.0;
    std::array<std::uint64_t, 256> counts{};
    for (const auto byte : bytes) ++counts[byte];
    double entropy = 0.0;
    for (const auto count : counts) {
        if (!count) continue;
        const double probability = static_cast<double>(count) / static_cast<double>(bytes.size());
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

std::vector<std::string> extract_strings(const std::vector<std::uint8_t>& bytes) {
    std::vector<std::string> strings;
    std::string current;
    const auto flush = [&]() {
        if (current.size() >= kMinStringLength && strings.size() < kMaxStrings) {
            if (current.size() > kMaxStringLength) current.resize(kMaxStringLength);
            strings.push_back(current);
        }
        current.clear();
    };
    for (const auto byte : bytes) {
        if (byte >= 32 && byte <= 126) current.push_back(static_cast<char>(byte));
        else flush();
        if (strings.size() >= kMaxStrings) break;
    }
    if (strings.size() < kMaxStrings) flush();
    return strings;
}

} // namespace

bool analyze_firmware_file(const std::string& path,
                           FirmwareAnalysis& result,
                           std::string& error,
                           const CancellationToken* cancellation) {
    result = FirmwareAnalysis{};
    result.path = path;
    error.clear();
    const std::filesystem::path input(path);
    if (input.filename().empty()) { error = "firmware path has no file name"; return false; }
    std::vector<std::uint8_t> window;
    window.reserve(kAnalysisWindow);
    std::string digest;
    const auto sink = [&](const std::uint8_t* data, std::size_t count, std::string&) {
        const auto copy = std::min(count, kAnalysisWindow - window.size());
        window.insert(window.end(), data, data + copy);
        return true;
    };
    constexpr std::uint64_t max_firmware_bytes = 64ULL * 1024ULL * 1024ULL;
    if (!read_confined_bundle_file(input.parent_path(), input.filename().string(), max_firmware_bytes,
                                   nullptr, result.size_bytes, digest, error, cancellation, sink)) {
        error = "unable to read firmware safely: " + error;
        return false;
    }
    if (result.size_bytes == 0) { error = "firmware is empty"; return false; }
    result.sha256 = std::move(digest);
    result.truncated = result.size_bytes > window.size();
    result.format = detect_format(window);
    result.architecture = detect_architecture(window);
    result.entropy_bits_per_byte = entropy_bits_per_byte(window);
    result.printable_strings = extract_strings(window);
    return true;
}

std::string firmware_analysis_summary(const FirmwareAnalysis& analysis) {
    std::ostringstream summary;
    summary << analysis.format;
    if (!analysis.architecture.empty()) summary << '/' << analysis.architecture;
    summary << ", " << analysis.size_bytes << " bytes, entropy "
            << std::fixed << std::setprecision(2) << analysis.entropy_bits_per_byte
            << " bits/byte, strings " << analysis.printable_strings.size();
    if (analysis.truncated) summary << ", windowed";
    return summary.str();
}

} // namespace spectre::core
