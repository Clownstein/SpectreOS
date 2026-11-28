/*
 * SPDX-License-Identifier: MIT
 */
#include "forensic_export.h"
#include "confined_file.h"
#include "module_manifest.h"
#include "ipc_transport.h"
#include "private_file.h"

#include "sha256.h"
#include "worker.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <set>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_map>
#include <utility>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace spectre::core {
namespace {

constexpr std::uint64_t kMaxManifestBytes = 16U * 1024U * 1024U;
constexpr std::size_t kMaxManifestFiles = 65536;

class IncompleteExportCleanup {
public:
    IncompleteExportCleanup(std::filesystem::path path, std::string& error)
        : path_(std::move(path)), error_(&error) {}
    ~IncompleteExportCleanup() noexcept {
        if (committed_) return;
        try {
            std::error_code cleanup_error;
            std::filesystem::remove_all(path_, cleanup_error);
            if (cleanup_error && error_) {
                if (!error_->empty()) error_->append("; ");
                error_->append("unable to remove incomplete export: ").append(cleanup_error.message());
            }
        }
        catch (...) { /* Never replace the export error with a cleanup exception. */ }
    }
    IncompleteExportCleanup(const IncompleteExportCleanup&) = delete;
    IncompleteExportCleanup& operator=(const IncompleteExportCleanup&) = delete;
    void commit() noexcept { committed_ = true; }

private:
    std::filesystem::path path_;
    std::string* error_;
    bool committed_{false};
};

bool valid_digest(const std::string& digest) {
    return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

std::string portable_path_key(std::string path) {
    for (auto& ch : path) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    return path;
}

bool write_new_file(const std::filesystem::path& path, const std::string& contents, std::string& error) {
    PrivateFileWriter output;
    if (!output.create(path, error)) { error = "unable to create private evidence file: " + error; return false; }
    if (!output.write(contents.data(), contents.size(), error)) { error = "unable to write evidence file: " + error; return false; }
    if (!output.close(error)) { error = "unable to close evidence file: " + error; return false; }
    return true;
}

bool copy_evidence_file(const std::filesystem::path& source, const std::filesystem::path& destination,
                        std::uint64_t max_size, const CancellationToken* cancellation, std::string& error) {
#ifdef _WIN32
    HANDLE input = CreateFileW(source.c_str(), GENERIC_READ | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (input == INVALID_HANDLE_VALUE) { error = "unable to open evidence payload: " + source.string(); return false; }
    struct InputGuard { HANDLE value{nullptr}; ~InputGuard() { if (value) CloseHandle(value); } } input_guard{input};
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(input) != FILE_TYPE_DISK || !GetFileInformationByHandle(input, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
        error = "evidence payload is linked or not regular: " + source.string(); return false;
    }
#else
    const int input = ::open(source.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (input < 0) { error = "unable to open evidence payload: " + source.string(); return false; }
    struct InputGuard { int value{-1}; ~InputGuard() { if (value >= 0) ::close(value); } } input_guard{input};
    struct stat info{};
    if (::fstat(input, &info) != 0 || !S_ISREG(info.st_mode)) {
        error = "evidence payload is linked or not regular: " + source.string(); return false;
    }
#endif
    PrivateFileWriter output;
    if (!output.create(destination, error)) { error = "unable to create private evidence payload: " + error; return false; }
    std::array<char, 65536> buffer{};
    std::uint64_t total = 0;
    for (;;) {
        if (cancellation && cancellation->cancelled()) { error = "forensic export cancelled"; return false; }
#ifdef _WIN32
        DWORD count = 0;
        if (!ReadFile(input, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) {
            error = "unable to read evidence payload: " + source.string(); return false;
        }
#else
        const auto count = ::read(input, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { error = "unable to read evidence payload: " + source.string(); return false; }
#endif
        if (count == 0) break;
        if (count > 0) {
            const auto amount = static_cast<std::uint64_t>(count);
            if (amount > max_size - total) { error = "evidence payload exceeds registered size: " + source.string(); return false; }
            total += amount;
            if (!output.write(buffer.data(), static_cast<std::size_t>(count), error)) {
                error = "unable to write evidence payload: " + error; return false;
            }
        }
    }
    if (!output.close(error)) { error = "unable to finish evidence payload: " + error; return false; }
    return true;
}

std::string events_json(const std::vector<SecurityEvent>& events) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"events\": [";
    bool first = true;
    for (const auto& event : events) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"event_id\": \"" << json_escape(event.event_id) << "\",\n"
             << "      \"module\": \"" << module_name(event.module) << "\",\n"
             << "      \"severity\": \"" << severity_name(event.severity) << "\",\n"
             << "      \"event_type\": \"" << json_escape(event.event_type) << "\",\n"
             << "      \"timestamp_ms\": " << event.timestamp_ms << ",\n"
             << "      \"summary\": \"" << json_escape(event.summary) << "\",\n"
             << "      \"details_json\": \"" << json_escape(event.details_json) << "\",\n"
             << "      \"source\": \"" << json_escape(event.source) << "\",\n"
             << "      \"correlation_id\": \"" << json_escape(event.correlation_id) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string cases_json(const std::vector<CaseRecord>& cases) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"cases\": [";
    bool first = true;
    for (const auto& record : cases) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"case_id\": \"" << json_escape(record.case_id) << "\",\n"
             << "      \"title\": \"" << json_escape(record.title) << "\",\n"
             << "      \"status\": \"" << json_escape(record.status) << "\",\n"
             << "      \"created_at_ms\": " << record.created_at_ms << ",\n"
             << "      \"updated_at_ms\": " << record.updated_at_ms << ",\n"
             << "      \"description\": \"" << json_escape(record.description) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string evidence_items_json(const std::vector<EvidenceItemRecord>& items) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"evidence_items\": [";
    bool first = true;
    for (const auto& item : items) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"evidence_id\": \"" << json_escape(item.evidence_id) << "\",\n"
             << "      \"case_id\": \"" << json_escape(item.case_id) << "\",\n"
             << "      \"kind\": \"" << json_escape(item.kind) << "\",\n"
             << "      \"title\": \"" << json_escape(item.title) << "\",\n"
             << "      \"path\": \"" << json_escape(item.path) << "\",\n"
             << "      \"sha256\": \"" << item.sha256 << "\",\n"
             << "      \"size_bytes\": " << item.size_bytes << ",\n"
             << "      \"created_at_ms\": " << item.created_at_ms << ",\n"
             << "      \"source\": \"" << json_escape(item.source) << "\",\n"
             << "      \"metadata_json\": \"" << json_escape(item.metadata_json) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

bool write_manifest_json(const std::filesystem::path& path, const ForensicExportResult& result,
                         std::int64_t created_at_ms, std::string& error) {
    PrivateFileWriter output;
    if (!output.create(path, error)) return false;
    std::uint64_t written = 0;
    const auto append = [&](const std::string& text) {
        if (text.size() > kMaxManifestBytes - written) {
            error = "bundle manifest exceeds the size limit";
            return false;
        }
        if (!output.write(text.data(), text.size(), error)) return false;
        written += text.size();
        return true;
    };
    std::ostringstream header;
    header << "{\n"
           << "  \"schema_version\": 1,\n"
           << "  \"manifest_id\": \"" << json_escape(result.manifest_id) << "\",\n"
           << "  \"case_id\": \"" << json_escape(result.case_id) << "\",\n"
           << "  \"created_at_ms\": " << created_at_ms << ",\n"
           << "  \"event_count\": " << result.event_count << ",\n"
           << "  \"case_count\": " << result.case_count << ",\n"
           << "  \"complete\": true,\n"
           << "  \"database_snapshot\": \"investigation.sqlite3\",\n"
           << "  \"table_counts\": {";
    if (!append(header.str())) return false;
    bool first_count = true;
    for (const auto& count : result.table_counts) {
        std::ostringstream entry;
        if (!first_count) entry << ',';
        first_count = false;
        entry << "\n    \"" << json_escape(count.first) << "\": " << count.second;
        if (!append(entry.str())) return false;
    }
    if (!append(std::string("\n  },\n  \"chain_hash\": \"") + result.chain_hash + "\",\n  \"files\": [")) return false;
    bool first_file = true;
    for (const auto& file : result.files) {
        std::ostringstream entry;
        if (!first_file) entry << ',';
        first_file = false;
        entry << "\n    {\n"
              << "      \"path\": \"" << json_escape(file.path) << "\",\n"
              << "      \"size_bytes\": " << file.size_bytes << ",\n"
              << "      \"sha256\": \"" << file.sha256 << "\"\n"
              << "    }";
        if (!append(entry.str())) return false;
    }
    if (!append("\n  ]\n}\n")) return false;
    return output.close(error);
}


} // namespace

std::string devices_json(const std::vector<DeviceRecord>& devices) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"devices\": [";
    bool first = true;
    for (const auto& record : devices) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"device_key\": \"" << json_escape(record.device_key) << "\",\n"
             << "      \"ip\": \"" << json_escape(record.ip) << "\",\n"
             << "      \"mac\": \"" << json_escape(record.mac) << "\",\n"
             << "      \"hostname\": \"" << json_escape(record.hostname) << "\",\n"
             << "      \"vendor\": \"" << json_escape(record.vendor) << "\",\n"
             << "      \"first_seen_ms\": " << record.first_seen_ms << ",\n"
             << "      \"last_seen_ms\": " << record.last_seen_ms << ",\n"
             << "      \"source\": \"" << json_escape(record.source) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string usb_devices_json(const std::vector<UsbDeviceRecord>& devices) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"usb_devices\": [";
    bool first = true;
    for (const auto& record : devices) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"device_key\": \"" << json_escape(record.device_key) << "\",\n"
             << "      \"vendor_id\": \"" << json_escape(record.vendor_id) << "\",\n"
             << "      \"product_id\": \"" << json_escape(record.product_id) << "\",\n"
             << "      \"manufacturer\": \"" << json_escape(record.manufacturer) << "\",\n"
             << "      \"product\": \"" << json_escape(record.product) << "\",\n"
             << "      \"device_class\": \"" << json_escape(record.device_class) << "\",\n"
             << "      \"first_seen_ms\": " << record.first_seen_ms << ",\n"
             << "      \"last_seen_ms\": " << record.last_seen_ms << "\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string advisories_json(const std::vector<AdvisoryRecord>& advisories) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"advisories\": [";
    bool first = true;
    for (const auto& record : advisories) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"advisory_id\": \"" << json_escape(record.advisory_id) << "\",\n"
             << "      \"title\": \"" << json_escape(record.title) << "\",\n"
             << "      \"severity\": \"" << json_escape(record.severity) << "\",\n"
             << "      \"product\": \"" << json_escape(record.product) << "\",\n"
             << "      \"version_hint\": \"" << json_escape(record.version_hint) << "\",\n"
             << "      \"published_at\": \"" << json_escape(record.published_at) << "\",\n"
             << "      \"reference\": \"" << json_escape(record.reference) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string advisory_correlations_json(const std::vector<AdvisoryCorrelationRecord>& correlations) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"advisory_correlations\": [";
    bool first = true;
    for (const auto& record : correlations) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"correlation_id\": \"" << json_escape(record.correlation_id) << "\",\n"
             << "      \"advisory_id\": \"" << json_escape(record.advisory_id) << "\",\n"
             << "      \"asset_type\": \"" << json_escape(record.asset_type) << "\",\n"
             << "      \"asset_key\": \"" << json_escape(record.asset_key) << "\",\n"
             << "      \"matched_field\": \"" << json_escape(record.matched_field) << "\",\n"
             << "      \"created_at_ms\": " << record.created_at_ms << "\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string packet_annotations_json(const std::vector<PacketAnnotationRecord>& annotations) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"packet_annotations\": [";
    bool first = true;
    for (const auto& record : annotations) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"annotation_id\": \"" << json_escape(record.annotation_id) << "\",\n"
             << "      \"capture_id\": \"" << json_escape(record.capture_id) << "\",\n"
             << "      \"packet_index\": " << record.packet_index << ",\n"
             << "      \"note\": \"" << json_escape(record.note) << "\",\n"
             << "      \"created_at_ms\": " << record.created_at_ms << "\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string case_notes_json(const std::vector<CaseNoteRecord>& notes) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"case_notes\": [";
    bool first = true;
    for (const auto& record : notes) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"note_id\": \"" << json_escape(record.note_id) << "\",\n"
             << "      \"case_id\": \"" << json_escape(record.case_id) << "\",\n"
             << "      \"event_id\": \"" << json_escape(record.event_id) << "\",\n"
             << "      \"note\": \"" << json_escape(record.note) << "\",\n"
             << "      \"created_at_ms\": " << record.created_at_ms << "\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string baselines_json(const std::vector<BaselineRecord>& baselines) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"baselines\": [";
    bool first = true;
    for (const auto& record : baselines) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"baseline_id\": \"" << json_escape(record.baseline_id) << "\",\n"
             << "      \"name\": \"" << json_escape(record.name) << "\",\n"
             << "      \"created_at_ms\": " << record.created_at_ms << ",\n"
             << "      \"source\": \"" << json_escape(record.source) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string playbook_runs_json(const std::vector<PlaybookRunRecord>& runs) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"playbook_runs\": [";
    bool first = true;
    for (const auto& record : runs) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"run_id\": \"" << json_escape(record.run_id) << "\",\n"
             << "      \"playbook_id\": \"" << json_escape(record.playbook_id) << "\",\n"
             << "      \"started_at_ms\": " << record.started_at_ms << ",\n"
             << "      \"finished_at_ms\": " << record.finished_at_ms << ",\n"
             << "      \"steps_total\": " << record.steps_total << ",\n"
             << "      \"steps_passed\": " << record.steps_passed << ",\n"
             << "      \"status\": \"" << json_escape(record.status) << "\"\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

std::string module_approvals_json(const std::vector<ModuleApprovalRecord>& approvals) {
    std::ostringstream json;
    json << "{\n  \"schema_version\": 1,\n  \"module_approvals\": [";
    bool first = true;
    for (const auto& record : approvals) {
        if (!first) json << ',';
        first = false;
        json << "\n    {\n"
             << "      \"approval_id\": \"" << json_escape(record.approval_id) << "\",\n"
             << "      \"module_id\": \"" << json_escape(record.module_id) << "\",\n"
             << "      \"action_id\": \"" << json_escape(record.action_id) << "\",\n"
             << "      \"manifest_sha256\": \"" << json_escape(record.manifest_sha256) << "\",\n"
             << "      \"approved\": " << (record.approved ? "true" : "false") << ",\n"
             << "      \"requested_at_ms\": " << record.requested_at_ms << ",\n"
             << "      \"approved_at_ms\": " << record.approved_at_ms << "\n"
             << "    }";
    }
    json << "\n  ]\n}\n";
    return json.str();
}

class JsonArrayStream {
public:
    bool open(const std::filesystem::path& path, const char* key, std::string& error) {
        if (!output_.create(path, error)) return false;
        const std::string prefix = std::string("{\n  \"schema_version\": 1,\n  \"") + key + "\": [";
        if (!output_.write(prefix.data(), prefix.size(), error)) return false;
        opened_ = true;
        return true;
    }

    bool append_serialized_page(const std::string& json, std::string& error) {
        const auto begin = json.find('[');
        constexpr char suffix[] = "\n  ]\n}\n";
        const auto suffix_position = json.rfind(suffix);
        if (begin == std::string::npos || suffix_position == std::string::npos || suffix_position < begin) {
            error = "unable to serialize forensic JSON page";
            return false;
        }
        const auto content_begin = begin + 1;
        const auto content_size = suffix_position - content_begin;
        bool has_content = false;
        for (std::size_t index = 0; index < content_size; ++index) {
            const auto ch = static_cast<unsigned char>(json[content_begin + index]);
            if (ch != ' ' && ch != '\n' && ch != '\r' && ch != '\t') { has_content = true; break; }
        }
        if (!has_content) return true;
        if (has_rows_ && !output_.write(",", 1, error)) return false;
        if (!output_.write(json.data() + content_begin, content_size, error)) return false;
        has_rows_ = true;
        return true;
    }

    bool finish(std::string& error) {
        if (!opened_) { error = "forensic JSON stream is not open"; return false; }
        constexpr char suffix[] = "\n  ]\n}\n";
        if (!output_.write(suffix, sizeof(suffix) - 1, error)) return false;
        opened_ = false;
        return output_.close(error);
    }

private:
    PrivateFileWriter output_;
    bool opened_{false};
    bool has_rows_{false};
};

template <typename Record, typename FetchPage, typename SerializePage, typename VisitRecord>
bool write_paged_json(const std::filesystem::path& path, const char* key, std::int64_t expected_count,
                      FetchPage fetch_page, SerializePage serialize_page, VisitRecord visit_record,
                      const CancellationToken* cancellation, std::string& error) {
    if (expected_count < 0) { error = std::string("negative record count for ") + key; return false; }
    JsonArrayStream output;
    if (!output.open(path, key, error)) return false;
    constexpr std::size_t page_size = 16;
    std::size_t offset = 0;
    std::int64_t total = 0;
    while (total < expected_count) {
        if (cancellation && cancellation->cancelled()) { error = "forensic export cancelled"; return false; }
        auto page = fetch_page(page_size, offset);
        if (page.empty()) break;
        if (page.size() > page_size || page.size() > static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max() - total)) {
            error = std::string("invalid page size while exporting ") + key;
            return false;
        }
        for (auto& record : page) {
            if (cancellation && cancellation->cancelled()) { error = "forensic export cancelled"; return false; }
            if (!visit_record(record, error)) return false;
        }
        const auto serialized = serialize_page(page);
        if (!output.append_serialized_page(serialized, error)) return false;
        const auto page_records = static_cast<std::int64_t>(page.size());
        total += page_records;
        if (offset > std::numeric_limits<std::size_t>::max() - page.size()) {
            error = std::string("record offset overflow while exporting ") + key;
            return false;
        }
        offset += page.size();
        if (page.size() < page_size) break;
    }
    if (total != expected_count) {
        error = std::string("incomplete snapshot read for ") + key + ": expected " +
                std::to_string(expected_count) + ", received " + std::to_string(total);
        return false;
    }
    return output.finish(error);
}

template <typename Record, typename FetchPage, typename SerializePage>
bool write_paged_json(const std::filesystem::path& path, const char* key, std::int64_t expected_count,
                      FetchPage fetch_page, SerializePage serialize_page,
                      const CancellationToken* cancellation, std::string& error) {
    return write_paged_json<Record>(path, key, expected_count, std::move(fetch_page),
                                    std::move(serialize_page),
                                    [](Record&, std::string&) { return true; }, cancellation, error);
}

std::string portable_anchor_id(const std::string& export_key, const std::string& anchor_id) {
    return "export-anchor-" + sha256_hex(export_key + "\n" + anchor_id);
}

bool anonymize_file_anchor_event(SecurityEvent& event, const std::string& export_key,
                                 InvestigationDatabase& snapshot, std::string& error) {
    constexpr const char* prefix = "trust.file_anchor.";
    if (event.event_type.rfind(prefix, 0) != 0) return true;
    if (event.correlation_id.empty()) {
        error = "file-anchor event has no correlation id; refusing to export its local path";
        return false;
    }
    JsonValue document;
    std::string parse_error;
    if (!parse_json(event.details_json, document, parse_error) || !document.is_object() ||
        document.object().size() != 3) {
        error = "file-anchor event details are malformed or contain unsupported fields";
        return false;
    }
    const auto* path = document.find("path");
    const auto* expected = document.find("expected_sha256");
    const auto* observed = document.find("observed_sha256");
    if (!path || !path->is_string() || !expected || !expected->is_string() ||
        !observed || !observed->is_string() ||
        event.correlation_id != "file-anchor-" + sha256_hex(path->string()).substr(0, 24)) {
        error = "file-anchor event path does not match its recorded identity";
        return false;
    }
    const auto export_id = portable_anchor_id(export_key, event.correlation_id);
    event.summary = std::string("File trust anchor ") + event.event_type.substr(std::char_traits<char>::length(prefix));
    event.correlation_id = export_id;
    event.details_json = std::string("{\"path\":\"local-anchor/") + json_escape(export_id) +
        "\",\"expected_sha256\":\"" + json_escape(expected->string()) +
        "\",\"observed_sha256\":\"" + json_escape(observed->string()) + "\"}";
    return snapshot.set_security_event_export_fields(event.event_id, event.summary, event.details_json,
                                                     event.correlation_id, error);
}

std::string compute_evidence_chain_hash(const std::vector<EvidenceFileRecord>& files) {
    std::string chain(64, '0');
    for (const auto& file : files) {
        chain = sha256_hex(chain + "\n" + file.path + "\n" +
                           std::to_string(file.size_bytes) + "\n" + file.sha256);
    }
    return chain;
}

bool export_forensic_bundle(InvestigationDatabase& database,
                            const std::string& export_root,
                            ForensicExportResult& result,
                            std::string& error, const CancellationToken* cancellation, const ForensicProgress& progress,
                            const std::string& case_id) {
    result = ForensicExportResult{};
    error.clear();
    const auto cancelled = [&]() {
        if (cancellation && cancellation->cancelled()) { error = "forensic export cancelled"; return true; }
        return false;
    };
    if (cancelled()) return false;
    if (!database.is_open()) {
        error = "database is not open";
        return false;
    }
    if (export_root.empty()) {
        error = "export root is empty";
        return false;
    }
    if (case_id.empty()) { error = "case id is empty"; return false; }
    if (case_id == "default" && !database.ensure_default_case(error)) return false;
    CaseRecord selected_case;
    bool case_found = false;
    if (!database.find_case(case_id, selected_case, case_found, error)) return false;
    if (!case_found) { error = "selected case does not exist"; return false; }

    result.manifest_id = make_event_id("forensic-export");
    result.case_id = case_id;

    std::error_code filesystem_error;
    const std::filesystem::path root(export_root);
    std::filesystem::create_directories(root, filesystem_error);
    if (filesystem_error) {
        error = "unable to create export root: " + filesystem_error.message();
        return false;
    }

    const auto export_dir = root / result.manifest_id;
    if (std::filesystem::exists(export_dir, filesystem_error)) {
        error = "export collision for " + result.manifest_id;
        return false;
    }
    if (!create_private_directory(export_dir, error)) {
        error = "unable to create private export directory: " + error;
        return false;
    }
    IncompleteExportCleanup cleanup(export_dir, error);
    result.export_directory = export_dir.string();

    // Every JSON view and payload selection derives from the same SQLite
    // backup, which also retains tables and columns not represented in JSON.
    if (progress) progress("Creating database snapshot");
    const auto snapshot_path = export_dir / "investigation.sqlite3";
    if (!database.write_snapshot(snapshot_path.string(), error, cancellation)) return false;
    InvestigationDatabase snapshot;
    if (!snapshot.open(snapshot_path.string(), error)) return false;
    if (!snapshot.enable_secure_delete_for_export(error)) return false;
    if (!snapshot.anonymize_evidence_manifest_paths_for_export(error)) return false;
    for (const char* table : {"events", "cases", "evidence_items", "devices", "usb_devices", "advisories",
                              "advisory_correlations", "packet_annotations", "case_notes", "baselines",
                              "playbook_runs", "playbook_steps", "module_approvals", "observations", "baseline_devices", "usb_baselines", "usb_baseline_devices",
                              "file_anchors", "evidence_manifests", "schema_migrations"}) {
        if (cancelled()) return false;
        const auto count = snapshot.export_table_count(table, error);
        if (count < 0) return false;
        result.table_counts[table] = count;
    }
    result.event_count = static_cast<std::size_t>(result.table_counts.at("events"));
    result.case_count = static_cast<std::size_t>(result.table_counts.at("cases"));

    // An export is portable and may leave the private data root. Replace local
    // TRUST paths and their path-derived identifiers only in the snapshot.
    const std::string export_alias_key = ipc::generate_control_token();
    if (!ipc::control_token_valid_format(export_alias_key)) {
        error = "unable to generate a private export alias key";
        return false;
    }
    constexpr std::size_t anchor_page_size = 16;
    const auto anchor_count = result.table_counts.at("file_anchors");
    std::size_t anchor_offset = 0;
    while (static_cast<std::uint64_t>(anchor_offset) < static_cast<std::uint64_t>(anchor_count)) {
        if (cancelled()) return false;
        auto anchors = snapshot.list_file_anchors(anchor_page_size, anchor_offset);
        if (anchors.empty()) {
            error = "incomplete snapshot read while anonymizing file anchors";
            return false;
        }
        for (const auto& anchor : anchors) {
            const auto export_id = portable_anchor_id(export_alias_key, anchor.anchor_id);
            if (!snapshot.set_file_anchor_export_identity(anchor.anchor_id, export_id,
                                                          "local-anchor/" + export_id, error)) return false;
        }
        if (anchor_offset > std::numeric_limits<std::size_t>::max() - anchors.size()) {
            error = "file-anchor export offset overflow";
            return false;
        }
        anchor_offset += anchors.size();
    }

    if (cancelled()) return false;

    if (progress) progress("Writing investigation views");
    const auto count = [&](const char* table) { return result.table_counts.at(table); };
    if (count("evidence_items") > 0) {
        if (progress) progress("Copying evidence payloads");
        const auto evidence_dir = export_dir / "evidence";
        if (!create_private_directory(evidence_dir, error)) {
            error = "unable to create private evidence payload directory: " + error;
            return false;
        }
    }
    std::unordered_map<std::string, std::size_t> evidence_files_by_path;
    const auto copy_evidence_item = [&](EvidenceItemRecord& item, std::string& item_error) {
        if (!valid_digest(item.sha256) || item.size_bytes < 0) {
            item_error = "evidence record has an invalid digest or size: " + item.evidence_id;
            return false;
        }
        const std::filesystem::path source_path(item.path);
        if (!std::filesystem::is_regular_file(source_path, filesystem_error) || filesystem_error) {
            item_error = "evidence payload is missing or not a regular file: " + item.path;
            return false;
        }
        // Keep both the original path and basename out of portable bundles.
        // A 128-bit digest prefix keeps paths short while making collisions
        // negligible; any observed filename collision still fails closed.
        const std::string relative = "evidence/" + item.sha256.substr(0, 32) + ".bin";
        const auto destination = export_dir / relative;
        const auto make_path_portable = [&]() {
            if (!snapshot.set_evidence_item_export_path(item.evidence_id, relative, item_error)) return false;
            item.path = relative;
            return true;
        };
        const auto prior = evidence_files_by_path.find(relative);
        if (prior != evidence_files_by_path.end()) {
            std::string source_digest;
            const auto source_size = std::filesystem::file_size(source_path, filesystem_error);
            std::uint64_t hashed_size = 0;
            if (filesystem_error || !sha256_file_hex_bounded(source_path.string(), static_cast<std::uint64_t>(item.size_bytes), source_digest, hashed_size, item_error, cancellation)) {
                if (item_error.empty()) item_error = "unable to verify evidence payload: " + item.path;
                return false;
            }
            const auto& prior_file = result.files[prior->second];
            if (prior_file.sha256 != item.sha256 || prior_file.size_bytes != static_cast<std::uint64_t>(item.size_bytes) ||
                source_size != prior_file.size_bytes || source_digest != item.sha256) {
                item_error = "evidence payload filename collision: " + item.path;
                return false;
            }
            return make_path_portable();
        }
        if (result.files.size() >= kMaxManifestFiles) {
            item_error = "too many files for a verifiable bundle";
            return false;
        }
        if (!copy_evidence_file(source_path, destination, static_cast<std::uint64_t>(item.size_bytes), cancellation, item_error)) return false;
        EvidenceFileRecord file;
        file.path = relative;
        file.size_bytes = std::filesystem::file_size(destination, filesystem_error);
        if (filesystem_error) {
            item_error = "unable to size copied evidence payload: " + destination.string();
            return false;
        }
        std::uint64_t hashed_size = 0;
        if (!sha256_file_hex_bounded(destination.string(), file.size_bytes, file.sha256, hashed_size, item_error, cancellation)) return false;
        if (hashed_size != file.size_bytes) { item_error = "copied file size changed during hashing: " + destination.string(); return false; }
        if (file.sha256 != item.sha256 || static_cast<std::int64_t>(file.size_bytes) != item.size_bytes) {
            item_error = "copied evidence payload does not match its registered digest: " + item.path;
            return false;
        }
        evidence_files_by_path.emplace(file.path, result.files.size());
        result.files.push_back(std::move(file));
        return make_path_portable();
    };
    if (!write_paged_json<EvidenceItemRecord>(export_dir / "evidence_items.json", "evidence_items", count("evidence_items"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_evidence_items(limit, offset); },
            evidence_items_json, copy_evidence_item, cancellation, error)) return false;
    if (!write_paged_json<SecurityEvent>(export_dir / "events.json", "events", count("events"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_events(limit, offset); }, events_json,
            [&](SecurityEvent& event, std::string& item_error) {
                return anonymize_file_anchor_event(event, export_alias_key, snapshot, item_error);
            }, cancellation, error) ||
        !write_paged_json<CaseRecord>(export_dir / "cases.json", "cases", count("cases"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_cases(limit, offset); }, cases_json, cancellation, error) ||
        !write_paged_json<DeviceRecord>(export_dir / "devices.json", "devices", count("devices"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_devices(limit, offset); }, devices_json, cancellation, error) ||
        !write_paged_json<UsbDeviceRecord>(export_dir / "usb_devices.json", "usb_devices", count("usb_devices"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_usb_devices(limit, offset); }, usb_devices_json, cancellation, error) ||
        !write_paged_json<AdvisoryRecord>(export_dir / "advisories.json", "advisories", count("advisories"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_advisories(limit, offset); }, advisories_json, cancellation, error) ||
        !write_paged_json<AdvisoryCorrelationRecord>(export_dir / "advisory_correlations.json", "advisory_correlations", count("advisory_correlations"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_advisory_correlations(limit, offset); }, advisory_correlations_json, cancellation, error) ||
        !write_paged_json<PacketAnnotationRecord>(export_dir / "packet_annotations.json", "packet_annotations", count("packet_annotations"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_all_packet_annotations(limit, offset); }, packet_annotations_json, cancellation, error) ||
        !write_paged_json<BaselineRecord>(export_dir / "baselines.json", "baselines", count("baselines"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_baselines(limit, offset); }, baselines_json, cancellation, error) ||
        !write_paged_json<PlaybookRunRecord>(export_dir / "playbook_runs.json", "playbook_runs", count("playbook_runs"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_playbook_runs(limit, offset); }, playbook_runs_json, cancellation, error) ||
        !write_paged_json<ModuleApprovalRecord>(export_dir / "module_approvals.json", "module_approvals", count("module_approvals"),
            [&](std::size_t limit, std::size_t offset) { return snapshot.list_module_approvals(limit, offset); }, module_approvals_json, cancellation, error)) return false;

    if (count("case_notes") < 0) { error = "invalid case note count"; return false; }
    JsonArrayStream notes_output;
    if (!notes_output.open(export_dir / "case_notes.json", "case_notes", error)) return false;
    std::size_t notes_offset = 0;
    std::int64_t notes_written = 0;
    constexpr std::size_t note_page_size = 16;
    std::size_t case_offset = 0;
    for (;;) {
        if (cancelled()) return false;
        const auto case_page = snapshot.list_cases(note_page_size, case_offset);
        if (case_page.empty()) break;
        for (const auto& case_record : case_page) {
            notes_offset = 0;
            for (;;) {
                if (cancelled()) return false;
                const auto note_page = snapshot.list_case_notes(case_record.case_id, note_page_size, notes_offset);
                if (note_page.empty()) break;
                if (!notes_output.append_serialized_page(case_notes_json(note_page), error)) return false;
                notes_written += static_cast<std::int64_t>(note_page.size());
                notes_offset += note_page.size();
                if (note_page.size() < note_page_size) break;
            }
        }
        case_offset += case_page.size();
        if (case_page.size() < note_page_size) break;
    }
    if (notes_written != count("case_notes")) {
        error = "incomplete snapshot read for case_notes: expected " + std::to_string(count("case_notes")) +
                ", received " + std::to_string(notes_written);
        return false;
    }
    if (!notes_output.finish(error)) return false;
    snapshot.close();

    for (const char* name : {"investigation.sqlite3", "events.json", "cases.json", "evidence_items.json", "devices.json", "usb_devices.json",
                             "advisories.json", "advisory_correlations.json", "packet_annotations.json", "case_notes.json",
                             "baselines.json", "playbook_runs.json", "module_approvals.json"}) {
        if (cancelled()) return false;
        const auto path = export_dir / name;
        EvidenceFileRecord file;
        file.path = name;
        file.size_bytes = std::filesystem::file_size(path, filesystem_error);
        if (filesystem_error) {
            error = "unable to size exported evidence file: " + path.string();
            return false;
        }
        std::uint64_t hashed_size = 0;
        if (!sha256_file_hex_bounded(path.string(), file.size_bytes, file.sha256, hashed_size, error, cancellation)) return false;
        if (hashed_size != file.size_bytes) { error = "exported file size changed during hashing: " + path.string(); return false; }
        result.files.push_back(file);
    }
    std::sort(result.files.begin(), result.files.end(), [](const auto& left, const auto& right) {
        return left.path < right.path;
    });
    if (result.files.size() > kMaxManifestFiles) { error = "too many files for a verifiable bundle"; return false; }
    std::set<std::string> portable_names;
    for (const auto& file : result.files) {
        if (!is_safe_bundle_path(file.path) || file.size_bytes > 9007199254740991ULL ||
            !portable_names.insert(portable_path_key(file.path)).second) {
            error = "bundle contains an unsafe or ambiguous file name: " + file.path; return false;
        }
    }
    result.chain_hash = compute_evidence_chain_hash(result.files);

    if (cancelled()) return false;

    const auto created_at_ms = unix_time_ms();
    if (progress) progress("Finalizing manifest");
    if (cancelled()) return false;
    const auto manifest_path = export_dir / "manifest.json";
    if (!write_manifest_json(manifest_path, result, created_at_ms, error)) return false;
    result.manifest_path = manifest_path.string();
    std::uint64_t manifest_size = 0;
    if (!sha256_file_hex_bounded(result.manifest_path, kMaxManifestBytes, result.manifest_sha256, manifest_size, error, cancellation)) return false;
    if (cancelled()) return false;

    EvidenceManifestRecord record;
    record.manifest_id = result.manifest_id;
    record.case_id = case_id;
    record.created_at_ms = created_at_ms;
    record.export_path = result.export_directory;
    record.manifest_sha256 = result.manifest_sha256;
    record.chain_hash = result.chain_hash;
    record.event_count = static_cast<std::int64_t>(result.event_count);
    record.case_count = static_cast<std::int64_t>(result.case_count);
    record.source = "forensic-export";
    if (!database.insert_evidence_manifest(record, error)) return false;
    cleanup.commit();
    return true;
}


bool verify_forensic_bundle(const std::string& export_directory,
                            ForensicVerificationResult& result,
                            std::string& error,
                            const std::string& expected_manifest_sha256,
                            const CancellationToken* cancellation, const ForensicProgress& progress) {
    result = ForensicVerificationResult{};
    error.clear();
    if (progress) progress("Verifying export bundle");
    const std::filesystem::path root(export_directory);
    std::string manifest;
    std::uint64_t manifest_size = 0;
    if (!expected_manifest_sha256.empty() && !valid_digest(expected_manifest_sha256)) {
        error = "expected manifest digest is invalid"; return false;
    }
    if (!read_confined_bundle_file(root, "manifest.json", kMaxManifestBytes, &manifest,
                                   manifest_size, result.manifest_sha256, error, cancellation)) return false;
    if (!expected_manifest_sha256.empty()) {
        if (result.manifest_sha256 != expected_manifest_sha256) { error = "manifest digest does not match trusted digest"; return false; }
        result.manifest_authenticated = true;
    }
    JsonValue document;
    if (!parse_json(manifest, document, error) || !document.is_object()) {
        if (error.empty()) error = "manifest must be a JSON object";
        return false;
    }
    const auto* version = document.find("schema_version");
    const auto* complete = document.find("complete");
    const auto* chain = document.find("chain_hash");
    const auto* files = document.find("files");
    if (!version || !version->is_number() || version->number() != 1 || !chain || !chain->is_string() ||
        !valid_digest(chain->string()) || !files || !files->is_array() || files->array().empty() ||
        files->array().size() > kMaxManifestFiles) {
        error = "manifest has invalid schema, chain hash, or file list"; return false;
    }
    // Legacy v1 manifests omit this field. New exports declare completeness
    // explicitly, and a bundle that claims to be incomplete is never verified.
    if (complete && (!complete->is_bool() || !complete->boolean())) {
        error = "manifest does not declare a complete export"; return false;
    }
    result.manifest_chain_hash = chain->string();

    std::vector<EvidenceFileRecord> manifest_files;
    std::set<std::string> portable_names;
    for (const auto& entry : files->array()) {
        if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
        if (!entry.is_object()) { error = "manifest file entry is not an object"; return false; }
        const auto* path = entry.find("path");
        const auto* file_size = entry.find("size_bytes");
        const auto* digest = entry.find("sha256");
        if (!path || !path->is_string() || !file_size || !file_size->is_number() || !digest || !digest->is_string()) {
            error = "manifest contains an incomplete file entry"; return false;
        }
        EvidenceFileRecord expected;
        expected.path = path->string();
        if (!is_safe_bundle_path(expected.path) || portable_path_key(expected.path) == "manifest.json") {
            error = "manifest contains a path outside the export bundle: " + expected.path;
            return false;
        }
        if (!portable_names.insert(portable_path_key(expected.path)).second) {
            error = "manifest contains duplicate or ambiguous paths"; return false;
        }
        const double number = file_size->number();
        if (!std::isfinite(number) || number < 0 || number > 9007199254740991.0 || std::floor(number) != number ||
            !valid_digest(digest->string())) {
            error = "manifest contains an invalid file size or digest"; return false;
        }
        expected.size_bytes = static_cast<std::uint64_t>(number);
        expected.sha256 = digest->string();
        manifest_files.push_back(expected);
    }

    std::vector<EvidenceFileRecord> actual_files;
    std::set<std::string> expected_paths;
    for (const auto& file : manifest_files) expected_paths.insert(file.path);
    expected_paths.insert("manifest.json");
    for (const auto& expected : manifest_files) {
        if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
        EvidenceFileRecord actual;
        actual.path = expected.path;
        std::string read_error;
        if (!read_confined_bundle_file(root, expected.path, expected.size_bytes, nullptr,
                                       actual.size_bytes, actual.sha256, read_error, cancellation)) {
            if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
            result.mismatches.push_back(expected.path + ": " + read_error);
            continue;
        }
        if (actual.size_bytes != expected.size_bytes || actual.sha256 != expected.sha256) {
            result.mismatches.push_back(expected.path + ": digest or size mismatch");
        }
        actual_files.push_back(actual);
    }

    // A valid manifest authenticates a complete bundle, not just a subset of
    // files. Reject added files and links so an unlisted payload cannot be
    // smuggled alongside an otherwise valid evidence export.
    std::error_code listing_error;
    std::filesystem::recursive_directory_iterator iterator(root, listing_error);
    const std::filesystem::recursive_directory_iterator end;
    if (listing_error) {
        error = "unable to enumerate forensic bundle: " + listing_error.message();
        return false;
    }
    std::size_t enumerated_entries = 0;
    constexpr std::size_t kMaxBundleEntries = kMaxManifestFiles * 2 + 1;
    while (iterator != end) {
        if (cancellation && cancellation->cancelled()) { error = "bundle verification cancelled"; return false; }
        if (++enumerated_entries > kMaxBundleEntries) {
            error = "forensic bundle contains too many filesystem entries";
            return false;
        }
        const auto status = iterator->symlink_status(listing_error);
        if (listing_error) {
            error = "unable to inspect forensic bundle entry: " + iterator->path().string();
            return false;
        }
        if (status.type() == std::filesystem::file_type::directory) {
            iterator.increment(listing_error);
            if (listing_error) { error = "unable to enumerate forensic bundle: " + listing_error.message(); return false; }
            continue;
        }
        if (status.type() != std::filesystem::file_type::regular) {
            result.mismatches.push_back(iterator->path().string() + ": unexpected link or non-regular entry");
            iterator.increment(listing_error);
            if (listing_error) { error = "unable to enumerate forensic bundle: " + listing_error.message(); return false; }
            continue;
        }
        const auto relative = iterator->path().lexically_relative(std::filesystem::path(root)).generic_string();
        if (!is_safe_bundle_path(relative) || expected_paths.erase(relative) == 0) {
            result.mismatches.push_back(relative + ": unexpected unlisted file");
        }
        iterator.increment(listing_error);
        if (listing_error) { error = "unable to enumerate forensic bundle: " + listing_error.message(); return false; }
    }

    result.files_checked = actual_files.size();
    if (actual_files.size() == manifest_files.size()) {
        result.computed_chain_hash = compute_evidence_chain_hash(actual_files);
        result.chain_valid = result.computed_chain_hash == result.manifest_chain_hash;
        if (!result.chain_valid) result.mismatches.push_back("chain hash mismatch");
    }
    else {
        result.computed_chain_hash.clear();
        result.chain_valid = false;
    }
    return result.mismatches.empty() && result.chain_valid;
}

} // namespace spectre::core
