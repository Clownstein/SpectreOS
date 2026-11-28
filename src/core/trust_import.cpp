/*
 * SPDX-License-Identifier: MIT
 */
#include "trust_import.h"
#include "confined_file.h"
#include "sha256.h"
#include "worker.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <map>
#include <filesystem>
#include <sstream>

namespace spectre::core {

std::string usb_snapshot_digest(const std::vector<UsbDeviceRecord>& devices) {
    std::map<std::string, UsbDeviceRecord> ordered;
    for (const auto& d : devices) ordered.emplace(d.device_key, d);
    std::string encoded;
    const auto append = [&](const std::string& value) { encoded += std::to_string(value.size()) + ':' + value; };
    for (const auto& item : ordered) {
        const auto& d = item.second;
        append(d.device_key); append(d.path); append(d.vendor_id); append(d.product_id);
        append(d.manufacturer); append(d.product); append(d.serial); append(d.device_class); append(d.source);
    }
    return sha256_hex(encoded);
}

UsbBaselineDiff compare_usb_baseline(const std::vector<UsbDeviceRecord>& baseline,
                                     const std::vector<UsbDeviceRecord>& current) {
    std::map<std::string, UsbDeviceRecord> before, after;
    for (const auto& d : baseline) before.emplace(d.device_key, d);
    for (const auto& d : current) after.emplace(d.device_key, d);
    UsbBaselineDiff diff;
    for (const auto& item : after) {
        const auto it = before.find(item.first);
        if (it == before.end()) { ++diff.added; continue; }
        const auto& a = it->second; const auto& b = item.second;
        if (a.path != b.path || a.vendor_id != b.vendor_id || a.product_id != b.product_id ||
            a.manufacturer != b.manufacturer || a.product != b.product || a.serial != b.serial ||
            a.device_class != b.device_class || a.source != b.source) ++diff.changed;
    }
    for (const auto& item : before) if (!after.count(item.first)) ++diff.not_seen;
    return diff;
}

void UsbBaselineApproval::arm(const std::string& source, const std::string& baseline_id,
                              const std::vector<UsbDeviceRecord>& devices, std::chrono::steady_clock::time_point now) {
    source_ = source; baseline_id_ = baseline_id; digest_ = usb_snapshot_digest(devices);
    deadline_ = now + std::chrono::seconds(90);
}
bool UsbBaselineApproval::confirm(const std::string& source, const std::string& baseline_id,
                                  const std::vector<UsbDeviceRecord>& devices, std::chrono::steady_clock::time_point now) {
    const bool valid = !digest_.empty() && source_ == source && baseline_id_ == baseline_id &&
                       now <= deadline_ && digest_ == usb_snapshot_digest(devices);
    reset(); return valid;
}
void UsbBaselineApproval::reset() { source_.clear(); baseline_id_.clear(); digest_.clear(); deadline_ = {}; }
namespace {

std::string stable_id(const char* prefix, const std::string& value) {
    return std::string(prefix) + '-' + sha256_hex(value);
}

TrustUsbDevice canonical_device(TrustUsbDevice device) {
    const auto lower = [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); };
    std::transform(device.vendor_id.begin(), device.vendor_id.end(), device.vendor_id.begin(), lower);
    std::transform(device.product_id.begin(), device.product_id.end(), device.product_id.begin(), lower);
    return device;
}

std::string scoped_device_key(const std::string& source, const TrustUsbDevice& device) {
    const auto kind = !device.serial.empty() ? "serial:" : (!device.path.empty() ? "path:" : "product:");
    return "usb-v2:" + sha256_hex(source) + ':' + sha256_hex(std::string(kind) + usb_device_key(device));
}

void append_json_field(std::string& json, const char* key, const std::string& value, bool& first) {
    if (!first) json += ',';
    first = false;
    json += '"';
    json += key;
    json += "\":\"";
    json += json_escape(value);
    json += '"';
}

} // namespace

std::string usb_device_json(const TrustUsbDevice& device, const std::string& source) {
    std::string json{"{"};
    bool first = true;
    append_json_field(json, "path", device.path, first);
    append_json_field(json, "vendor_id", device.vendor_id, first);
    append_json_field(json, "product_id", device.product_id, first);
    append_json_field(json, "manufacturer", device.manufacturer, first);
    append_json_field(json, "product", device.product, first);
    append_json_field(json, "serial", device.serial, first);
    append_json_field(json, "class", device.device_class, first);
    append_json_field(json, "source", source, first);
    json += '}';
    return json;
}

TrustImportService::TrustImportService(EventBus& event_bus, InvestigationDatabase* database)
    : event_bus_(event_bus), database_(database) {}

bool TrustImportService::import_text(const std::string& text,
                                     const std::string& source,
                                     TrustImportResult& result,
                                     std::string& error,
                                     const CancellationToken* cancellation) {
    result = TrustImportResult{};
    error.clear();

    TrustFixture fixture;
    if (!parse_trust_fixture(text, fixture, error)) return false;
    return import_inventory(fixture, source, result, error, cancellation);
}

bool TrustImportService::import_file(const std::string& path, const std::string& source,
                                     TrustImportResult& result, std::string& error,
                                     const CancellationToken* cancellation) {
    result = TrustImportResult{}; error.clear();
    if (cancellation && cancellation->cancelled()) { error = "USB import cancelled"; return false; }
    const std::filesystem::path input_path(path);
    std::string text, digest;
    std::uint64_t size = 0;
    if (!read_confined_bundle_file(input_path.parent_path(), input_path.filename().string(),
                                   4U * 1024U * 1024U, &text, size, digest, error, cancellation)) {
        if (cancellation && cancellation->cancelled()) error = "USB import cancelled";
        else error = "unable to read USB inventory safely: " + error;
        return false;
    }
    return import_text(text, source, result, error, cancellation);
}

bool TrustImportService::import_inventory(const TrustFixture& fixture, const std::string& source,
                                         TrustImportResult& result, std::string& error,
                                         const CancellationToken* cancellation) {
    result = TrustImportResult{};
    error.clear();
    const auto safe_text = [](const std::string& text) {
        return text.size() <= 512 && std::all_of(text.begin(), text.end(), [](unsigned char ch) { return ch >= 32 && ch != 127; });
    };
    if (source.empty() || !safe_text(source) || !safe_text(fixture.name) || fixture.devices.size() > 4096) {
        error = "invalid USB inventory source or size"; return false;
    }
    std::map<std::string, std::string> observations;
    for (const auto& raw : fixture.devices) {
        if (cancellation && cancellation->cancelled()) { error = "USB import cancelled"; return false; }
        const auto canonical = canonical_device(raw);
        if (!valid_trust_usb_device(raw) ||
            !observations.emplace(scoped_device_key(source, canonical), usb_device_json(canonical, source)).second) {
            error = "invalid or duplicate USB device identity"; return false;
        }
    }
    struct Transaction { InvestigationDatabase* db{nullptr}; bool active = false; ~Transaction() { if (db && active) db->rollback_transaction(); } } transaction{database_};
    if (database_) {
        if (!database_->begin_transaction(error)) return false;
        transaction.active = true;
    }
    std::vector<SecurityEvent> publish_after_commit;
    result.devices = fixture.devices.size();

    const auto now = unix_time_ms();
    const std::string fixture_name = fixture.name.empty() ? "unnamed USB inventory" : fixture.name;
    std::string snapshot;
    for (const auto& item : observations) {
        snapshot += std::to_string(item.first.size()) + ':' + item.first +
                    std::to_string(item.second.size()) + ':' + item.second;
    }
    const std::string correlation = "trust-inventory:" + source + ":" + sha256_hex(snapshot);

    SecurityEvent import_event;
    import_event.event_id = stable_id("trust-import", correlation);
    import_event.module = Module::Trust;
    import_event.severity = Severity::Info;
    import_event.event_type = "trust.usb_inventory.imported";
    import_event.timestamp_ms = now;
    import_event.summary = "USB inventory imported: " + fixture_name;
    import_event.details_json = std::string{"{\"devices\":\""} + std::to_string(fixture.devices.size()) + "\"}";
    import_event.source = source;
    import_event.correlation_id = correlation;

    const bool import_is_new = !database_ || !database_->event_exists(import_event.event_id);
    if (import_is_new) {
        if (database_ && !database_->insert_event(import_event, error)) return false;
        publish_after_commit.push_back(import_event);
    }
    if (import_is_new) ++result.new_events;

    for (const auto& raw : fixture.devices) {
        if (cancellation && cancellation->cancelled()) { error = "USB import cancelled"; return false; }
        const auto usb = canonical_device(raw);
        const std::string key = scoped_device_key(source, usb);
        SecurityEvent device_event;
        device_event.event_id = stable_id("trust-usb", source + ':' + key);
        device_event.module = Module::Trust;
        device_event.severity = usb.device_class == "hid" || usb.device_class == "mass-storage" ?
            Severity::Low : Severity::Info;
        device_event.event_type = "usb.device.observed";
        device_event.timestamp_ms = now;
        device_event.summary = "USB device observed: " + usb_device_label(usb);
        device_event.details_json = usb_device_json(usb, source);
        device_event.source = source;
        device_event.correlation_id = correlation;

        const bool device_is_new = !database_ || !database_->event_exists(device_event.event_id);
        if (device_is_new) {
            if (database_ && !database_->insert_event(device_event, error)) return false;
            publish_after_commit.push_back(device_event);
        }
        if (device_is_new) ++result.new_events;

        if (database_) {
            UsbDeviceRecord record;
            record.device_key = key;
            record.path = usb.path;
            record.vendor_id = usb.vendor_id;
            record.product_id = usb.product_id;
            record.manufacturer = usb.manufacturer;
            record.product = usb.product;
            record.serial = usb.serial;
            record.device_class = usb.device_class;
            record.first_seen_ms = now;
            record.last_seen_ms = now;
            record.source = source;

            UsbDeviceRecord previous;
            bool found = false;
            if (!database_->find_usb_device_checked(key, previous, found, error)) return false;
            if (found) {
                record.first_seen_ms = previous.first_seen_ms;
                const bool changed = previous.path != record.path ||
                    previous.vendor_id != record.vendor_id ||
                    previous.product_id != record.product_id ||
                    previous.manufacturer != record.manufacturer ||
                    previous.product != record.product ||
                    previous.device_class != record.device_class;
                if (changed) {
                    SecurityEvent change_event;
                    change_event.event_id = make_event_id("trust-usb-change");
                    change_event.module = Module::Trust;
                    change_event.severity = Severity::Medium;
                    change_event.event_type = "usb.device.changed";
                    change_event.timestamp_ms = now;
                    change_event.summary = "USB device descriptor changed: " + usb_device_label(usb);
                    change_event.details_json = usb_device_json(usb, source);
                    change_event.source = source;
                    change_event.correlation_id = correlation;
                    if (!database_->insert_event(change_event, error)) return false;
                    publish_after_commit.push_back(change_event);
                    ++result.new_events;
                    ++result.changed_devices;
                }
            }

            if (!database_->upsert_usb_device(record, error)) return false;
            ++result.devices_upserted;
            result.current_devices.push_back(record);

            if (device_is_new && !database_->insert_observation(device_event.event_id,
                                                                "usb.device",
                                                                key,
                                                                device_event.details_json,
                                                                error)) {
                return false;
            }
        }
    }

    if (cancellation && cancellation->cancelled()) { error = "USB import cancelled"; return false; }
    if (database_) {
        if (!database_->commit_transaction(error)) return false;
        transaction.active = false;
    }
    for (const auto& event : publish_after_commit) event_bus_.publish(event);

    result.database_persisted = database_ && database_->is_open();
    return true;
}

} // namespace spectre::core
