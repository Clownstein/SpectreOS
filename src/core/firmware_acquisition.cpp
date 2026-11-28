// SPDX-License-Identifier: MIT
#include "firmware_acquisition.h"
#include "confined_file.h"
#include "private_file.h"
#include "sha256.h"
#include <filesystem>
#include <utility>

namespace spectre::core {
namespace {
class IncompleteAcquisitionCleanup {
public:
    explicit IncompleteAcquisitionCleanup(std::filesystem::path path) : path_(std::move(path)) {}
    ~IncompleteAcquisitionCleanup() noexcept {
        if (committed_) return;
        try {
            std::error_code ignored;
            std::filesystem::remove_all(path_, ignored);
        }
        catch (...) { /* Keep cleanup failures from replacing the acquisition result. */ }
    }
    IncompleteAcquisitionCleanup(const IncompleteAcquisitionCleanup&) = delete;
    IncompleteAcquisitionCleanup& operator=(const IncompleteAcquisitionCleanup&) = delete;
    void commit() noexcept { committed_ = true; }

private:
    std::filesystem::path path_;
    bool committed_{false};
};
} // namespace

bool acquire_firmware_evidence(InvestigationDatabase& database, EventBus& events,
                               const std::string& input_path, const std::string& export_root,
                               const CancellationToken* cancellation,
                               FirmwareAcquisitionResult& result, std::string& error,
                               const std::string& case_id) {
    result = FirmwareAcquisitionResult{}; error.clear();
    const auto cancelled = [&] { return cancellation && cancellation->cancelled(); };
    if (!database.is_open() || input_path.empty() || export_root.empty() || case_id.empty()) { error = "invalid firmware acquisition request"; return false; }
    if (case_id == "default" && !database.ensure_default_case(error)) return false;
    CaseRecord selected_case;
    bool case_found = false;
    if (!database.find_case(case_id, selected_case, case_found, error)) return false;
    if (!case_found) { error = "selected case does not exist"; return false; }
    if (cancelled()) { error = "firmware acquisition cancelled"; return false; }
    std::error_code ec;
    const auto base = std::filesystem::path(export_root) / "acquisitions";
    std::filesystem::create_directories(base, ec);
    if (ec) { error = "unable to create acquisition directory: " + ec.message(); return false; }
    const auto id = make_event_id("firmware-evidence");
    const auto directory = base / id;
    if (!create_private_directory(directory, error)) { error = "unable to create private acquisition directory: " + error; return false; }
    IncompleteAcquisitionCleanup cleanup(directory);
    const auto output_path = directory / "firmware.bin";
    PrivateFileWriter output;
    if (!output.create(output_path, error)) { error = "unable to create private retained firmware: " + error; return false; }
    constexpr std::uint64_t max_bytes = 64ULL * 1024ULL * 1024ULL;
    std::uint64_t size = 0;
    std::string digest;
    const std::filesystem::path source_path(input_path);
    const auto sink = [&](const std::uint8_t* data, std::size_t count, std::string& sink_error) {
        if (cancelled()) { sink_error = "firmware acquisition cancelled"; return false; }
        return output.write(data, count, sink_error);
    };
    if (!read_confined_bundle_file(source_path.parent_path(), source_path.filename().string(),
                                   max_bytes, nullptr, size, digest, error, cancellation, sink)) {
        if (cancelled()) error = "firmware acquisition cancelled";
        else error = "unable to read firmware input safely: " + error;
        return false;
    }
    if (!output.close(error)) { error = "unable to close retained firmware: " + error; return false; }
    if (!size) { error = "firmware input is empty"; return false; }
    if (cancelled()) { error = "firmware acquisition cancelled"; return false; }
    FirmwareAnalysis analysis;
    if (!analyze_firmware_file(output_path.string(), analysis, error, cancellation)) return false;
    if (analysis.sha256 != digest || analysis.size_bytes != size) { error = "retained firmware changed during analysis"; return false; }
    if (cancelled()) { error = "firmware acquisition cancelled"; return false; }

    EvidenceItemRecord item;
    item.evidence_id = id;
    item.case_id = case_id;
    item.kind = "firmware";
    item.title = "User-selected firmware image";
    item.path = output_path.string();
    item.sha256 = digest;
    item.size_bytes = static_cast<std::int64_t>(size);
    item.created_at_ms = unix_time_ms();
    item.source = "local-firmware";
    // Retain provenance without persisting the operator's local path, which
    // can disclose usernames, directory names, or incident workspace layout.
    item.metadata_json = std::string("{\"simulated\":false,\"source\":\"operator-selected-local-file\"") +
        ",\"format\":\"" + json_escape(analysis.format) + "\",\"architecture\":\"" +
        json_escape(analysis.architecture) + "\",\"static_analysis_only\":true,\"windowed\":" +
        (analysis.truncated ? "true}" : "false}");
    SecurityEvent event;
    event.event_id = make_event_id("lens-firmware");
    event.module = Module::Lens;
    event.severity = Severity::Info;
    event.event_type = "lens.firmware.analyzed";
    event.timestamp_ms = item.created_at_ms;
    event.summary = "Firmware analyzed: " + firmware_analysis_summary(analysis);
    event.details_json = item.metadata_json;
    event.source = item.source;
    event.correlation_id = item.evidence_id;

    if (!database.begin_transaction(error)) return false;
    struct Rollback { InvestigationDatabase& db; bool active = true; ~Rollback() { if (active) db.rollback_transaction(); } } rollback{database};
    bool inserted = false;
    if (!database.insert_evidence_item(item, error, &inserted) || !inserted) {
        if (error.empty()) error = "firmware evidence identifier collision";
        return false;
    }
    if (!database.insert_event(event, error) || !database.commit_transaction(error)) return false;
    rollback.active = false;
    cleanup.commit();
    result.evidence = std::move(item);
    result.analysis = std::move(analysis);
    events.publish(event);
    return true;
}
}
