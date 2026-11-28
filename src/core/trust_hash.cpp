// SPDX-License-Identifier: MIT
#include "trust_hash.h"

#include "sha256.h"
#include "worker.h"
#include "confined_file.h"

#include <filesystem>
#include <fstream>
#include <algorithm>

namespace spectre::core {

bool load_trust_anchor_selection(const std::string& selection_path, std::string& path, std::string& error) {
    path.clear(); error.clear();
    const std::filesystem::path selection(selection_path);
    std::string text;
    std::uint64_t size = 0; std::string digest;
    if (!read_confined_bundle_file(selection.parent_path(), selection.filename().string(), 4098,
                                   &text, size, digest, error)) {
        error = "unable to read anchor selection safely: " + error;
        return false;
    }
    if (!text.empty() && text.back() == '\n') text.pop_back();
    if (!text.empty() && text.back() == '\r') text.pop_back();
    if (text.empty() || text.size() > 4096 || std::any_of(text.begin(), text.end(), [](unsigned char ch) { return ch < 32 || ch == 127; }) ||
        !std::filesystem::path(text).is_absolute()) {
        error = "anchor selection must contain one absolute path"; return false;
    }
    path = text;
    return true;
}

bool verify_file_hash_anchor(const std::string& path,
                             EventBus& event_bus,
                             InvestigationDatabase* database,
                             const std::string& source,
                             FileHashVerificationResult& result,
                             std::string& error,
                             const CancellationToken* cancellation) {
    result = FileHashVerificationResult{};
    result.path = path;
    error.clear();

    if (!database || !database->is_open()) { error = "file trust anchor requires an open investigation database"; return false; }

    std::error_code filesystem_error;
    const auto status = std::filesystem::status(path, filesystem_error);
    if (filesystem_error && filesystem_error != std::errc::no_such_file_or_directory) {
        error = "unable to inspect trust anchor file: " + filesystem_error.message(); return false;
    }
    const bool exists = !filesystem_error && std::filesystem::exists(status);
    if (exists && !std::filesystem::is_regular_file(status)) { error = "trust anchor path is not a regular file"; return false; }
    if (exists) {
        std::uint64_t observed_size = 0;
        if (!sha256_file_hex_bounded(path, 64ULL * 1024ULL * 1024ULL, result.digest, observed_size, error, cancellation)) return false;
        result.size_bytes = static_cast<std::int64_t>(observed_size);
    }
    if (cancellation && cancellation->cancelled()) { error = "anchor verification cancelled"; return false; }
    if (!database->begin_transaction(error)) return false;
    struct Rollback { InvestigationDatabase* db{nullptr}; bool active = true; ~Rollback() { if (db && active) db->rollback_transaction(); } } rollback{database};
    FileAnchorRecord previous;
    bool had_anchor = false;
    if (!database->find_file_anchor_checked(path, previous, had_anchor, error)) return false;
    const auto now = unix_time_ms();

    if (!exists) {
        if (!had_anchor) {
            error = "file does not exist and has no trust anchor: " + path;
            return false;
        }
        result.previous_digest = previous.sha256;
        result.status = "missing";
        result.changed = true;
    }
    else {
        if (!had_anchor) {
            result.status = "created";
            result.anchor_created = true;
        }
        else {
            result.previous_digest = previous.sha256;
            result.changed = previous.sha256 != result.digest;
            result.status = result.changed ? "changed" : "verified";
        }
    }

    FileAnchorRecord anchor;
    anchor.anchor_id = "file-anchor-" + sha256_hex(path).substr(0, 24);
    anchor.path = path;
    anchor.sha256 = had_anchor ? previous.sha256 : result.digest;
    anchor.size_bytes = had_anchor ? previous.size_bytes : result.size_bytes;
    anchor.first_seen_ms = had_anchor ? previous.first_seen_ms : now;
    anchor.last_seen_ms = now;
    anchor.status = result.status;
    anchor.source = source;
    if (!database->upsert_file_anchor(anchor, error)) return false;

    SecurityEvent event;
    event.event_id = make_event_id("trust-file");
    event.module = Module::Trust;
    event.severity = result.status == "changed" || result.status == "missing" ? Severity::High :
        result.status == "created" ? Severity::Low : Severity::Info;
    event.event_type = "trust.file_anchor." + result.status;
    event.timestamp_ms = now;
    event.summary = "File trust anchor " + result.status + ": " + std::filesystem::path(path).filename().string();
    event.details_json = std::string{"{\"path\":\""} + json_escape(path) + "\",\"expected_sha256\":\"" +
                         json_escape(anchor.sha256) + "\",\"observed_sha256\":\"" + json_escape(result.digest) + "\"}";
    event.source = source;
    event.correlation_id = anchor.anchor_id;

    if (!database->insert_event(event, error)) return false;
    if (cancellation && cancellation->cancelled()) { error = "anchor verification cancelled"; return false; }
    if (!database->commit_transaction(error)) return false;
    rollback.active = false;
    event_bus.publish(event);
    result.event_published = true;
    return true;
}

} // namespace spectre::core
