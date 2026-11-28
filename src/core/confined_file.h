// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>

namespace spectre::core {
class CancellationToken;
using ConfinedFileSink = std::function<bool(const std::uint8_t*, std::size_t, std::string&)>;
bool is_safe_bundle_path(const std::string& relative);
// Reads a regular, singly-linked bundle file without traversing links. Paths
// are validated as portable relative paths. If contents is non-null, at most
// max_bytes are returned; otherwise the file is streamed.
bool read_confined_bundle_file(const std::filesystem::path& root, const std::string& relative,
                               std::uint64_t max_bytes, std::string* contents,
                               std::uint64_t& size, std::string& digest, std::string& error,
                               const CancellationToken* cancellation = nullptr,
                               const ConfinedFileSink& sink = {});
}
