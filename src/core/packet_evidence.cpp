// SPDX-License-Identifier: MIT
#include "packet_evidence.h"
#include "private_file.h"
#include "sha256.h"
#include "confined_file.h"
#include <filesystem>
#include <utility>

namespace spectre::core {
namespace {
class IncompleteCaptureCleanup {
public:
    explicit IncompleteCaptureCleanup(std::filesystem::path path) : path_(std::move(path)) {}
    ~IncompleteCaptureCleanup() noexcept {
        if (committed_) return;
        try {
            std::error_code ignored;
            std::filesystem::remove_all(path_, ignored);
        }
        catch (...) { /* Do not mask the original capture failure. */ }
    }
    IncompleteCaptureCleanup(const IncompleteCaptureCleanup&) = delete;
    IncompleteCaptureCleanup& operator=(const IncompleteCaptureCleanup&) = delete;
    void commit() noexcept { committed_ = true; }

private:
    std::filesystem::path path_;
    bool committed_{false};
};

class UnregisteredCaptureCleanup {
public:
    explicit UnregisteredCaptureCleanup(std::filesystem::path path) : path_(std::move(path)) {}
    ~UnregisteredCaptureCleanup() noexcept {
        if (committed_) return;
        try {
            std::error_code ignored;
            std::filesystem::remove_all(path_, ignored);
        }
        catch (...) { /* Do not mask the database registration failure. */ }
    }
    UnregisteredCaptureCleanup(const UnregisteredCaptureCleanup&) = delete;
    UnregisteredCaptureCleanup& operator=(const UnregisteredCaptureCleanup&) = delete;
    void commit() noexcept { committed_ = true; }

private:
    std::filesystem::path path_;
    bool committed_{false};
};
} // namespace

bool read_packet_file(const std::string& path, std::vector<std::uint8_t>& bytes, std::string& error) {
    bytes.clear(); error.clear();
    const std::filesystem::path input_path(path);
    std::string contents, digest; std::uint64_t size = 0;
    if (!read_confined_bundle_file(input_path.parent_path(), input_path.filename().string(),
                                   kMaxPacketFileBytes, &contents, size, digest, error)) {
        error = "unable to read packet input safely: " + error; return false;
    }
    if (size == 0 || size > kMaxPacketFileBytes) {
        error = "packet input is empty or exceeds 64 MiB"; return false;
    }
    bytes.assign(contents.begin(), contents.end());
    return true;
}

bool write_packet_evidence_file(const std::string& root, const std::vector<std::uint8_t>& bytes,
                                const std::string& source, EvidenceItemRecord& item, std::string& error) {
    item = EvidenceItemRecord{}; error.clear();
    if (root.empty() || source.empty() || bytes.empty() || bytes.size() > kMaxPacketFileBytes) {
        error = "invalid packet evidence request"; return false;
    }
    std::error_code ec;
    const auto base = std::filesystem::path(root) / "captures";
    std::filesystem::create_directories(base, ec);
    if (ec) { error = "unable to create capture directory: " + ec.message(); return false; }
    const auto id = make_event_id("packet-evidence");
    const auto dir = base / id;
    if (!create_private_directory(dir, error)) {
        error = "unable to create private capture directory: " + error; return false;
    }
    IncompleteCaptureCleanup cleanup(dir);
    const auto path = dir / "capture.pcap";
    {
        PrivateFileWriter output;
        if (!output.create(path, error)) { error = "unable to create private capture evidence: " + error; return false; }
        if (!output.write(bytes.data(), bytes.size(), error)) { error = "unable to write capture evidence: " + error; return false; }
        if (!output.close(error)) { error = "unable to close capture evidence: " + error; return false; }
    }
    const auto expected = sha256_hex(bytes.data(), bytes.size());
    std::string actual;
    std::uint64_t actual_size = 0;
    if (!sha256_file_hex_bounded(path.string(), bytes.size(), actual, actual_size, error)) return false;
    if (actual != expected || actual_size != bytes.size()) {
        error = "retained capture does not match analyzed bytes"; return false;
    }
    item.evidence_id = id;
    item.case_id = "default";
    item.kind = "pcap-capture";
    item.title = "Retained packet capture";
    item.path = path.string();
    item.sha256 = actual;
    item.size_bytes = static_cast<std::int64_t>(bytes.size());
    item.created_at_ms = unix_time_ms();
    item.source = source;
    item.metadata_json = "{\"retained\":true}";
    cleanup.commit();
    return true;
}

bool write_packet_evidence_file_from_path(const std::string& root, const std::string& input_path,
                                         const std::string& source, EvidenceItemRecord& item,
                                         std::string& error, const CancellationToken* cancellation) {
    item = EvidenceItemRecord{};
    error.clear();
    if (root.empty() || input_path.empty() || source.empty()) {
        error = "invalid packet evidence request";
        return false;
    }
    const auto input = std::filesystem::path(input_path);
    std::error_code ec;
    const auto base = std::filesystem::path(root) / "captures";
    std::filesystem::create_directories(base, ec);
    if (ec) { error = "unable to create capture directory: " + ec.message(); return false; }
    const auto id = make_event_id("packet-evidence");
    const auto directory = base / id;
    if (!create_private_directory(directory, error)) {
        error = "unable to create private capture directory: " + error;
        return false;
    }
    IncompleteCaptureCleanup cleanup(directory);
    const auto path = directory / "capture.pcap";
    PrivateFileWriter output;
    if (!output.create(path, error)) { error = "unable to create private capture evidence: " + error; return false; }
    std::uint64_t size = 0;
    std::string digest;
    const auto sink = [&](const std::uint8_t* data, std::size_t count, std::string& sink_error) {
        return output.write(data, count, sink_error);
    };
    if (!read_confined_bundle_file(input.parent_path(), input.filename().string(), kMaxPacketFileBytes,
                                   nullptr, size, digest, error, cancellation, sink)) {
        error = "unable to read packet evidence safely: " + error;
        return false;
    }
    if (size == 0) { error = "packet evidence input is empty"; return false; }
    if (!output.close(error)) { error = "unable to close packet evidence: " + error; return false; }
    std::string actual_digest;
    std::uint64_t actual_size = 0;
    if (!sha256_file_hex_bounded(path.string(), size, actual_digest, actual_size, error, cancellation) ||
        actual_size != size || actual_digest != digest) {
        if (error.empty()) error = "retained capture does not match analyzed bytes";
        return false;
    }
    item.evidence_id = id;
    item.case_id = "default";
    item.kind = "pcap-capture";
    item.title = "Retained packet capture";
    item.path = path.string();
    item.sha256 = digest;
    item.size_bytes = static_cast<std::int64_t>(size);
    item.created_at_ms = unix_time_ms();
    item.source = source;
    item.metadata_json = "{\"retained\":true}";
    cleanup.commit();
    return true;
}

bool retain_packet_evidence(InvestigationDatabase& database, const std::string& root,
                            const std::vector<std::uint8_t>& bytes, const std::string& source,
                            EvidenceItemRecord& item, std::string& error) {
    item = EvidenceItemRecord{};
    if (!database.is_open()) { error = "database is not open"; return false; }
    if (!write_packet_evidence_file(root, bytes, source, item, error)) return false;
    UnregisteredCaptureCleanup cleanup(std::filesystem::path(item.path).parent_path());
    bool inserted = false;
    if (!database.insert_evidence_item(item, error, &inserted)) {
        item = EvidenceItemRecord{};
        return false;
    }
    if (!inserted) {
        error = "capture evidence identifier collision";
        item = EvidenceItemRecord{};
        return false;
    }
    cleanup.commit();
    return true;
}
} // namespace spectre::core
