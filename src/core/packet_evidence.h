// SPDX-License-Identifier: MIT
#pragma once
#include "investigation_database.h"
#include <cstdint>
#include <string>
#include <vector>

namespace spectre::core {
class CancellationToken;
constexpr std::size_t kMaxPacketFileBytes = 64U * 1024U * 1024U;
bool read_packet_file(const std::string& path, std::vector<std::uint8_t>& bytes, std::string& error);
bool write_packet_evidence_file(const std::string& root, const std::vector<std::uint8_t>& bytes,
                                const std::string& source, EvidenceItemRecord& item, std::string& error);
bool write_packet_evidence_file_from_path(const std::string& root, const std::string& input_path,
                                         const std::string& source, EvidenceItemRecord& item,
                                         std::string& error, const CancellationToken* cancellation = nullptr);
bool retain_packet_evidence(InvestigationDatabase& database, const std::string& root,
                            const std::vector<std::uint8_t>& bytes, const std::string& source,
                            EvidenceItemRecord& item, std::string& error);
} // namespace spectre::core
