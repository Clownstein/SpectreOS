/*
 * SPDX-License-Identifier: MIT
 */
#include "intel_import.h"
#include "confined_file.h"
#include "sha256.h"
#include "worker.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <sstream>
#include <fstream>
#include <filesystem>

namespace spectre::core {
namespace {

class ImportTransaction {
public:
    explicit ImportTransaction(InvestigationDatabase* database) : database_(database) {}
    ~ImportTransaction() { if (active_) database_->rollback_transaction(); }
    bool begin(std::string& error) {
        if (!database_) return true;
        active_ = database_->begin_transaction(error);
        return active_;
    }
    bool commit(std::string& error) {
        if (!active_) return true;
        if (!database_->commit_transaction(error)) return false;
        active_ = false;
        return true;
    }
private:
    InvestigationDatabase* database_;
    bool active_ = false;
};

std::string correlation_id(const std::string& advisory, const std::string& type, const std::string& asset) {
    const auto field = [](const std::string& s) { return std::to_string(s.size()) + ":" + s; };
    return "intel-correlation-v2-" + sha256_hex(field(advisory) + field(type) + field(asset));
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

bool contains_text(const std::string& haystack, const std::string& needle) {
    if (needle.empty() || needle.size() > haystack.size()) return false;
    const auto equal_folded = [](unsigned char left, unsigned char right) {
        return std::tolower(left) == std::tolower(right);
    };
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(), equal_folded) != haystack.end();
}

bool contains_normalized(const std::string& haystack, const std::string& needle) {
    return !needle.empty() && haystack.find(needle) != std::string::npos;
}

} // namespace

std::size_t count_advisory_asset_correlations(InvestigationDatabase& database,
                                              const std::vector<AdvisoryRecord>& advisories) {
    constexpr std::size_t page_size = 64;
    const auto network_count = database.count_devices();
    const auto usb_count = database.count_usb_devices();
    if (network_count < 0 || usb_count < 0) return 0;
    std::size_t correlations = 0;
    for (const auto& advisory : advisories) {
        bool matched = false;
        for (std::size_t offset = 0; offset < static_cast<std::size_t>(network_count) && !matched; offset += page_size) {
            const auto devices = database.list_devices(page_size, offset);
            for (const auto& device : devices) {
                if (contains_text(device.vendor, advisory.product) ||
                    contains_text(device.hostname, advisory.product)) {
                    matched = true;
                    break;
                }
            }
        }
        for (std::size_t offset = 0; offset < static_cast<std::size_t>(usb_count) && !matched; offset += page_size) {
            const auto devices = database.list_usb_devices(page_size, offset);
            for (const auto& device : devices) {
                if (contains_text(device.manufacturer, advisory.product) ||
                    contains_text(device.product, advisory.product)) {
                    matched = true;
                    break;
                }
            }
        }
        if (matched) ++correlations;
    }
    return correlations;
}

// Called inside the import transaction so an error or limit breach rolls back
// every advisory, correlation and event from this import.
static std::size_t sync_advisory_asset_correlations(InvestigationDatabase& database,
                                             const std::vector<AdvisoryRecord>& advisories,
                                             const std::string& source,
                                             const std::function<bool(const AdvisoryCorrelationRecord&, std::string&)>& on_inserted,
                                             std::string& error,
                                             const CancellationToken* cancellation,
                                             std::int64_t correlation_limit) {
    error.clear();
    constexpr std::int64_t max_network_devices = 4096;
    constexpr std::int64_t max_usb_devices = 4096;
    const auto network_count = database.count_devices();
    const auto usb_count = database.count_usb_devices();
    if (network_count < 0 || usb_count < 0 || network_count > max_network_devices || usb_count > max_usb_devices) {
        error = "asset inventory exceeds bounded INTEL correlation capacity";
        return 0;
    }
    auto network_devices = database.list_devices(static_cast<std::size_t>(max_network_devices));
    auto usb_devices = database.list_usb_devices(static_cast<std::size_t>(max_usb_devices));
    if (network_count != static_cast<std::int64_t>(network_devices.size()) ||
        usb_count != static_cast<std::int64_t>(usb_devices.size())) {
        error = "unable to read complete asset inventory for correlation";
        return 0;
    }
    for (auto& device : network_devices) {
        device.vendor = lower(std::move(device.vendor));
        device.hostname = lower(std::move(device.hostname));
    }
    for (auto& device : usb_devices) {
        device.manufacturer = lower(std::move(device.manufacturer));
        device.product = lower(std::move(device.product));
    }
    auto stored_correlations = database.count_advisory_correlations();
    if (stored_correlations < 0) { error = "unable to count stored advisory correlations"; return 0; }
    std::size_t correlations = 0;
    const auto now = unix_time_ms();

    auto add_match = [&](const AdvisoryRecord& advisory,
                         const std::string& asset_type,
                         const std::string& asset_key,
                         const std::string& matched_field) {
        if (asset_key.empty()) return;
        AdvisoryCorrelationRecord correlation;
        correlation.advisory_id = advisory.advisory_id;
        correlation.asset_type = asset_type;
        correlation.asset_key = asset_key;
        correlation.matched_field = matched_field;
        correlation.correlation_id = correlation_id(advisory.advisory_id, asset_type, asset_key);
        correlation.created_at_ms = now;
        correlation.source = source;
        bool was_inserted = false;
        if (!database.insert_advisory_correlation(correlation, error, &was_inserted)) return;
        if (was_inserted && ++stored_correlations > correlation_limit) {
            error = "advisory correlation storage limit exceeded"; return;
        }
        ++correlations;
        if (was_inserted && on_inserted && !on_inserted(correlation, error)) return;
    };

    for (const auto& advisory : advisories) {
        const auto product = lower(advisory.product);
        for (const auto& device : network_devices) {
            if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return correlations; }
            if (contains_normalized(device.vendor, product))
                add_match(advisory, "network.device", device.device_key, "vendor");
            else if (contains_normalized(device.hostname, product))
                add_match(advisory, "network.device", device.device_key, "hostname");
            if (!error.empty()) return correlations;
        }
        for (const auto& device : usb_devices) {
            if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return correlations; }
            if (contains_normalized(device.manufacturer, product))
                add_match(advisory, "usb.device", device.device_key, "manufacturer");
            else if (contains_normalized(device.product, product))
                add_match(advisory, "usb.device", device.device_key, "product");
            if (!error.empty()) return correlations;
        }
    }
    return correlations;
}

IntelImportService::IntelImportService(EventBus& event_bus, InvestigationDatabase* database, IntelStorageLimits limits)
    : event_bus_(event_bus), database_(database), limits_(limits) {}

bool IntelImportService::import_file(const std::string& path, const std::string& source,
                                     IntelImportResult& result, std::string& error,
                                     const CancellationToken* cancellation, const IntelProgress& progress) {
    result = IntelImportResult{};
    error.clear();
    if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return false; }
    if (progress) progress("Reading advisory input");
    const auto input_path = std::filesystem::path(path);
    std::string text, digest;
    std::uint64_t size = 0;
    if (!read_confined_bundle_file(input_path.parent_path(), input_path.filename().string(),
                                   kMaxIntelImportBytes, &text, size, digest, error, cancellation)) {
        if (cancellation && cancellation->cancelled()) error = "INTEL import cancelled";
        else error = "unable to read advisory input safely: " + error;
        return false;
    }
    return import_text(text, source, result, error, cancellation, progress);
}

bool IntelImportService::import_text(const std::string& text,
                                     const std::string& source,
                                     IntelImportResult& result,
                                     std::string& error, const CancellationToken* cancellation,
                                     const IntelProgress& progress) {
    result = IntelImportResult{};
    error.clear();
    if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return false; }
    if (limits_.advisories < 1 || limits_.advisories > kMaxStoredIntelAdvisories ||
        limits_.correlations < 1 || limits_.correlations > kMaxStoredIntelCorrelations) {
        error = "invalid INTEL storage limits"; return false;
    }
    if (progress) progress("Validating advisories");
    IntelFixture fixture;
    if (!parse_intel_fixture(text, fixture, error)) return false;
    ImportTransaction transaction(database_);
    if (!transaction.begin(error)) return false;
    std::int64_t event_rowid_start = 0;
    if (database_ && !database_->event_rowid_watermark(event_rowid_start, error)) return false;
    result.advisories = fixture.advisories.size();

    for (auto& advisory : fixture.advisories) {
        if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return false; }
        if (advisory.retrieved_at.empty()) advisory.retrieved_at = fixture.retrieved_at;
        // Provenance is supplied by the import workflow, not by file content.
        advisory.source = source;
        if (database_) {
            if (!database_->upsert_advisory(advisory, error)) return false;
            ++result.advisories_upserted;
        }
    }
    if (database_) {
        const auto count = database_->count_advisories();
        if (count < 0) { error = "unable to count stored advisories"; return false; }
        if (count > limits_.advisories) { error = "advisory storage limit exceeded"; return false; }
    }
    if (database_) {
        if (progress) progress("Correlating assets");
        if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return false; }
        const auto insert_correlation_event = [&](const AdvisoryCorrelationRecord& correlation, std::string& event_error) {
            if (cancellation && cancellation->cancelled()) { event_error = "INTEL import cancelled"; return false; }
            SecurityEvent correlation_event;
            correlation_event.event_id = "intel-correlation-event-" + correlation.correlation_id;
            correlation_event.module = Module::Intel;
            correlation_event.severity = Severity::Medium;
            correlation_event.event_type = "intel.asset.correlated";
            correlation_event.timestamp_ms = unix_time_ms();
            correlation_event.summary = "Advisory correlated to " + correlation.asset_type + ": " + correlation.advisory_id;
            correlation_event.details_json = std::string{R"JSON({"asset_key":")JSON"} + json_escape(correlation.asset_key) +
                                             R"JSON(","matched_field":")JSON" + json_escape(correlation.matched_field) + R"JSON("})JSON";
            correlation_event.source = source;
            correlation_event.correlation_id = correlation.correlation_id;
            return database_->event_exists(correlation_event.event_id) || database_->insert_event(correlation_event, event_error);
        };
        result.correlations = sync_advisory_asset_correlations(*database_, fixture.advisories, source,
            insert_correlation_event, error, cancellation, limits_.correlations);
        if (!error.empty()) return false;
    }

    const std::string correlation = "intel-import:" + source + ":" + sha256_hex(text);
    SecurityEvent event;
    event.event_id = "intel-import-" + sha256_hex(correlation);
    event.module = Module::Intel;
    event.severity = result.correlations > 0 ? Severity::Medium : Severity::Info;
    event.event_type = "intel.advisories.imported";
    event.timestamp_ms = unix_time_ms();
    event.summary = "Intel cache imported: " + std::to_string(fixture.advisories.size()) +
                    " advisories, " + std::to_string(result.correlations) + " asset correlations";
    event.details_json = std::string{"{\"advisories\":\""} + std::to_string(fixture.advisories.size()) +
                         "\",\"correlations\":\"" + std::to_string(result.correlations) + "\"}";
    event.source = source;
    event.correlation_id = correlation;

    result.new_import_event = !database_ || !database_->event_exists(event.event_id);
    if (result.new_import_event) {
        if (database_ && !database_->insert_event(event, error)) return false;
    }
    std::int64_t event_rowid_end = event_rowid_start;
    if (database_ && !database_->event_rowid_watermark(event_rowid_end, error)) return false;
    if (cancellation && cancellation->cancelled()) { error = "INTEL import cancelled"; return false; }
    if (!transaction.commit(error)) return false;
    if (!database_) {
        if (result.new_import_event) event_bus_.publish(event);
    } else {
        constexpr std::size_t event_page_size = 64;
        std::int64_t cursor = event_rowid_start;
        bool import_event_published = false;
        while (cursor < event_rowid_end) {
            std::vector<SecurityEvent> page;
            std::int64_t last_rowid = cursor;
            std::string notification_error;
            if (!database_->list_events_between_rowids(cursor, event_rowid_end, event_page_size,
                                                       page, last_rowid, notification_error)) {
                result.notification_error = notification_error;
                break;
            }
            if (page.empty() || last_rowid <= cursor) {
                result.notification_error = "event notification stream ended before the committed import range";
                break;
            }
            for (const auto& published : page) {
                if (published.event_id == event.event_id) import_event_published = true;
                event_bus_.publish(published);
            }
            cursor = last_rowid;
        }
        if (result.new_import_event && !import_event_published) event_bus_.publish(event);
    }
    result.database_persisted = database_ && database_->is_open();
    return true;
}

} // namespace spectre::core
