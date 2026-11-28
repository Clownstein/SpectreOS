// SPDX-License-Identifier: MIT
#pragma once

#include "event_bus.h"
#include "investigation_database.h"

#include <cstdint>
#include <string>

namespace spectre::core {
class CancellationToken;

bool load_trust_anchor_selection(const std::string& selection_path, std::string& path, std::string& error);

struct FileHashVerificationResult {
    std::string path;
    std::string digest;
    std::string previous_digest;
    std::string status;
    std::int64_t size_bytes{0};
    bool anchor_created{false};
    bool changed{false};
    bool event_published{false};
};

bool verify_file_hash_anchor(const std::string& path,
                             EventBus& event_bus,
                             InvestigationDatabase* database,
                             const std::string& source,
                             FileHashVerificationResult& result,
                             std::string& error,
                             const CancellationToken* cancellation = nullptr);

} // namespace spectre::core
