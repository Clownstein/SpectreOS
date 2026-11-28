/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "investigation_database.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <map>
#include <vector>

namespace spectre::core {

struct EvidenceFileRecord {
    std::string path;
    std::uint64_t size_bytes{0};
    std::string sha256;
};

struct ForensicVerificationResult {
    std::size_t files_checked{0};
    bool chain_valid{false};
    bool manifest_authenticated{false};
    std::string manifest_sha256;
    std::string manifest_chain_hash;
    std::string computed_chain_hash;
    std::vector<std::string> mismatches;
};

struct ForensicExportResult {
    std::string manifest_id;
    std::string case_id{"default"};
    std::string export_directory;
    std::string manifest_path;
    std::string manifest_sha256;
    std::string chain_hash;
    std::size_t event_count{0};
    std::size_t case_count{0};
    std::map<std::string, std::int64_t> table_counts;
    std::vector<EvidenceFileRecord> files;
};

using ForensicProgress = std::function<void(const std::string&)>;

// Writes a new immutable evidence export directory containing JSON evidence
// files and a SHA-256 hash-chained manifest. Existing files are never
// overwritten; the generated manifest id makes each export unique.
bool export_forensic_bundle(InvestigationDatabase& database,
                            const std::string& export_root,
                            ForensicExportResult& result,
                            std::string& error,
                            const CancellationToken* cancellation = nullptr,
                            const ForensicProgress& progress = {},
                            const std::string& case_id = "default");

// Verifies schema-v1 file hashes and chain. A non-empty trusted manifest digest
// also authenticates the manifest; without it only internal consistency is shown.
bool verify_forensic_bundle(const std::string& export_directory,
                            ForensicVerificationResult& result,
                            std::string& error,
                            const std::string& expected_manifest_sha256 = {},
                            const CancellationToken* cancellation = nullptr,
                            const ForensicProgress& progress = {});

std::string compute_evidence_chain_hash(const std::vector<EvidenceFileRecord>& files);

} // namespace spectre::core
