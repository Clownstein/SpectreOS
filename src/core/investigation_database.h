/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "security_event.h"

#include <cstdint>
#include <string>
#include <vector>

struct sqlite3;

namespace spectre::core {
class CancellationToken;

struct CaseRecord {
    std::string case_id;
    std::string title;
    std::string status;
    std::int64_t created_at_ms{0};
    std::int64_t updated_at_ms{0};
    std::string description;
};

struct BaselineRecord {
    std::string baseline_id;
    std::string name;
    std::int64_t created_at_ms{0};
    std::string source;
};

struct DeviceRecord {
    std::string device_key;
    std::string ip;
    std::string mac;
    std::string hostname;
    std::string vendor;
    std::int64_t first_seen_ms{0};
    std::int64_t last_seen_ms{0};
    std::string source;
};

struct PlaybookRunRecord {
    std::string run_id;
    std::string playbook_id;
    std::int64_t started_at_ms{0};
    std::int64_t finished_at_ms{0};
    std::int64_t steps_total{0};
    std::int64_t steps_passed{0};
    std::string status;
};

struct EvidenceItemRecord {
    std::string evidence_id;
    std::string case_id;
    std::string kind;
    std::string title;
    std::string path;
    std::string sha256;
    std::int64_t size_bytes{0};
    std::int64_t created_at_ms{0};
    std::string source;
    std::string metadata_json;
};

struct AdvisoryRecord {
    std::string advisory_id;
    std::string title;
    std::string severity;
    std::string product;
    std::string version_hint;
    std::string published_at;
    std::string retrieved_at;
    std::string source;
    std::string summary;
    std::string reference;
};

struct EvidenceManifestRecord {
    std::string manifest_id;
    std::string case_id;
    std::int64_t created_at_ms{0};
    std::string export_path;
    std::string manifest_sha256;
    std::string chain_hash;
    std::int64_t event_count{0};
    std::int64_t case_count{0};
    std::string source;
};

struct AdvisoryCorrelationRecord {
    std::string correlation_id;
    std::string advisory_id;
    std::string asset_type;
    std::string asset_key;
    std::string matched_field;
    std::int64_t created_at_ms{0};
    std::string source;
};

struct FileAnchorRecord {
    std::string anchor_id;
    std::string path;
    std::string sha256;
    std::int64_t size_bytes{0};
    std::int64_t first_seen_ms{0};
    std::int64_t last_seen_ms{0};
    std::string status;
    std::string source;
};

struct CaseNoteRecord {
    std::string note_id;
    std::string case_id;
    std::string event_id;
    std::string note;
    std::int64_t created_at_ms{0};
    std::string source;
};

struct PacketAnnotationRecord {
    std::string annotation_id;
    std::string capture_id;
    std::int64_t packet_index{0};
    std::string note;
    std::int64_t created_at_ms{0};
    std::string source;
};

struct PlaybookStepRecord {
    std::string run_id, step_id, title, message;
    std::int64_t ordinal{0};
    bool passed{false};
};

struct ModuleApprovalRecord {
    std::string approval_id;
    std::string module_id;
    std::string action_id;
    std::string manifest_sha256;
    bool approved{false};
    std::int64_t requested_at_ms{0};
    std::int64_t approved_at_ms{0};
    std::string source;
};

struct UsbDeviceRecord {
    std::string device_key;
    std::string path;
    std::string vendor_id;
    std::string product_id;
    std::string manufacturer;
    std::string product;
    std::string serial;
    std::string device_class;
    std::int64_t first_seen_ms{0};
    std::int64_t last_seen_ms{0};
    std::string source;
};

// Threading contract: instances are NOT internally synchronized. SQLite's
// default serialized mode makes individual statements safe across threads,
// but multi-statement transactions (e.g. create_baseline) are only atomic
// when callers serialize access externally, as the daemon does with its
// database_mutex. Single-threaded UI use needs no external locking.
class InvestigationDatabase {
public:
    InvestigationDatabase() = default;
    ~InvestigationDatabase();

    InvestigationDatabase(const InvestigationDatabase&) = delete;
    InvestigationDatabase& operator=(const InvestigationDatabase&) = delete;

    bool open(const std::string& path, std::string& error);
    void close();
    [[nodiscard]] bool is_open() const;

    // Copy a transactionally consistent SQLite snapshot into a new file.
    bool write_snapshot(const std::string& path, std::string& error, const CancellationToken* cancellation = nullptr) const;
    // Count rows in an explicitly supported export table; -1 indicates error.
    std::int64_t export_table_count(const std::string& table, std::string& error) const;
    bool get_storage_bounds(std::int64_t& current_bytes, std::int64_t& maximum_bytes,
                            std::string& error) const;

    bool migrate(std::string& error);
    // Callers must serialize access for the full transaction lifetime.
    bool begin_transaction(std::string& error);
    bool commit_transaction(std::string& error);
    void rollback_transaction();
    bool insert_event(const SecurityEvent& event, std::string& error);
    [[nodiscard]] bool event_exists(const std::string& event_id) const;
    bool find_latest_event(Module module, const std::string& event_type, SecurityEvent& event,
                          bool& found, std::string& error) const;
    bool insert_observation(const std::string& event_id,
                            const std::string& kind,
                            const std::string& subject,
                            const std::string& data_json,
                            std::string& error);
    bool upsert_device(const DeviceRecord& device, std::string& error);
    bool create_baseline(const BaselineRecord& baseline,
                         const std::vector<DeviceRecord>& devices,
                         std::string& error,
                         const SecurityEvent* event = nullptr);
    bool latest_baseline(BaselineRecord& baseline) const;
    bool latest_baseline_for_source(const std::string& source, BaselineRecord& baseline,
                                    bool& found, std::string& error) const;
    std::int64_t count_baseline_devices(const std::string& baseline_id, std::string& error) const;
    std::vector<DeviceRecord> list_baseline_devices(const std::string& baseline_id,
                                                    std::size_t limit = 1000) const;
    [[nodiscard]] std::int64_t count_baselines() const;
    bool ensure_default_case(std::string& error);
    bool create_case(const CaseRecord& record, std::string& error, bool* inserted = nullptr);
    bool set_case_status(const std::string& case_id, const std::string& status,
                         std::int64_t updated_at_ms, std::string& error);
    bool find_case(const std::string& case_id, CaseRecord& record,
                   bool& found, std::string& error) const;
    [[nodiscard]] std::vector<CaseRecord> list_cases(std::size_t limit = 20, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_cases() const;
    bool upsert_usb_device(const UsbDeviceRecord& device, std::string& error);
    bool find_usb_device(const std::string& device_key, UsbDeviceRecord& device) const;
    bool find_usb_device_checked(const std::string& device_key, UsbDeviceRecord& device,
                                 bool& found, std::string& error) const;
    [[nodiscard]] std::vector<UsbDeviceRecord> list_usb_devices(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_usb_devices() const;
    // USB baselines are immutable snapshots; callers must serialize transactions.
    bool create_usb_baseline(const BaselineRecord& baseline, const std::vector<UsbDeviceRecord>& devices,
                             std::string& error, const SecurityEvent* event = nullptr,
                             const std::string& expected_baseline_id = {});
    bool latest_usb_baseline_for_source(const std::string& source, BaselineRecord& baseline,
                                        bool& found, std::string& error) const;
    bool list_usb_baseline_devices(const std::string& baseline_id, std::vector<UsbDeviceRecord>& devices,
                                   std::string& error) const;
    bool insert_evidence_manifest(const EvidenceManifestRecord& manifest, std::string& error);
    [[nodiscard]] std::vector<EvidenceManifestRecord> list_evidence_manifests(std::size_t limit = 20) const;
    [[nodiscard]] std::int64_t count_evidence_manifests() const;
    bool upsert_advisory(const AdvisoryRecord& advisory, std::string& error);
    bool insert_advisory_correlation(const AdvisoryCorrelationRecord& correlation, std::string& error, bool* inserted = nullptr);
    [[nodiscard]] std::vector<AdvisoryCorrelationRecord> list_advisory_correlations(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_advisory_correlations() const;
    [[nodiscard]] std::vector<AdvisoryRecord> search_advisories(const std::string& query, std::size_t limit = 20) const;
    [[nodiscard]] std::vector<AdvisoryRecord> list_advisories(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_advisories() const;
    bool insert_evidence_item(const EvidenceItemRecord& item, std::string& error, bool* inserted = nullptr);
    bool find_evidence_item(const std::string& evidence_id, EvidenceItemRecord& item,
                            bool& found, std::string& error) const;
    bool set_evidence_item_export_path(const std::string& evidence_id,
                                       const std::string& bundle_relative_path,
                                       std::string& error);
    [[nodiscard]] std::vector<EvidenceItemRecord> list_evidence_items(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_evidence_items() const;
    bool upsert_file_anchor(const FileAnchorRecord& anchor, std::string& error);
    bool find_file_anchor(const std::string& path, FileAnchorRecord& anchor) const;
    bool find_file_anchor_checked(const std::string& path, FileAnchorRecord& anchor,
                                  bool& found, std::string& error) const;
    [[nodiscard]] std::vector<FileAnchorRecord> list_file_anchors(std::size_t limit = 100, std::size_t offset = 0) const;
    bool set_file_anchor_export_identity(const std::string& anchor_id,
                                         const std::string& export_id,
                                         const std::string& export_path,
                                         std::string& error);
    bool set_security_event_export_fields(const std::string& event_id,
                                          const std::string& summary,
                                          const std::string& details_json,
                                          const std::string& correlation_id,
                                          std::string& error);
    bool enable_secure_delete_for_export(std::string& error);
    bool anonymize_evidence_manifest_paths_for_export(std::string& error);
    [[nodiscard]] std::int64_t count_file_anchors() const;
    bool insert_case_note(const CaseNoteRecord& note, std::string& error, bool* inserted = nullptr);
    [[nodiscard]] std::vector<CaseNoteRecord> list_case_notes(const std::string& case_id, std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_case_notes(const std::string& case_id) const;
    bool insert_packet_annotation(const PacketAnnotationRecord& annotation, std::string& error, bool* inserted = nullptr);
    [[nodiscard]] std::vector<PacketAnnotationRecord> list_packet_annotations(const std::string& capture_id, std::size_t limit = 100) const;
    [[nodiscard]] std::int64_t count_packet_annotations(const std::string& capture_id) const;
    bool insert_playbook_run(const PlaybookRunRecord& run, std::string& error);
    bool insert_playbook_step(const PlaybookStepRecord& step, std::string& error);
    bool list_playbook_steps(const std::string& run_id, std::vector<PlaybookStepRecord>& steps, std::string& error) const;
    [[nodiscard]] std::vector<BaselineRecord> list_baselines(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::vector<ModuleApprovalRecord> list_module_approvals(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::vector<PacketAnnotationRecord> list_all_packet_annotations(std::size_t limit = 200, std::size_t offset = 0) const;
    bool upsert_module_approval(const ModuleApprovalRecord& approval, std::string& error);
    bool find_module_approval(const std::string& module_id,
                              const std::string& action_id,
                              const std::string& manifest_sha256,
                              ModuleApprovalRecord& approval) const;
    [[nodiscard]] std::vector<PlaybookRunRecord> list_playbook_runs(std::size_t limit = 20, std::size_t offset = 0) const;
    [[nodiscard]] std::int64_t count_events() const;
    bool event_rowid_watermark(std::int64_t& rowid, std::string& error) const;
    bool list_events_between_rowids(std::int64_t after_rowid, std::int64_t through_rowid,
                                    std::size_t limit, std::vector<SecurityEvent>& events,
                                    std::int64_t& last_rowid, std::string& error) const;
    [[nodiscard]] std::int64_t count_devices() const;
    [[nodiscard]] std::vector<SecurityEvent> list_events(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::vector<DeviceRecord> list_devices(std::size_t limit = 100, std::size_t offset = 0) const;
    [[nodiscard]] std::string last_error() const;

    static constexpr int kSchemaVersion = 16;

private:
    bool exec(const char* sql, std::string& error) const;
    bool ensure_advisory_search(std::string& error) const;

    sqlite3* db_{nullptr};
};

} // namespace spectre::core
