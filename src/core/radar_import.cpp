/*
 * SPDX-License-Identifier: MIT
 */
#include "radar_import.h"
#include "sha256.h"
#include "worker.h"

#include <algorithm>
#include <cstdint>
#include <sstream>
#include <set>

namespace spectre::core {
namespace {

std::string stable_id(const char* prefix, const std::string& value) {
    return std::string(prefix) + '-' + sha256_hex(value);
}

std::string device_key_for(const RadarHost& host) {
    return !host.mac.empty() ? host.mac : host.ip;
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

std::string radar_device_json(const RadarHost& host, const std::string& source) {
    std::string json{"{"};
    bool first = true;
    append_json_field(json, "ip", host.ip, first);
    append_json_field(json, "mac", host.mac, first);
    append_json_field(json, "hostname", host.hostname, first);
    append_json_field(json, "vendor", host.vendor, first);
    append_json_field(json, "source", source, first);
    json += '}';
    return json;
}

RadarImportService::RadarImportService(EventBus& event_bus, InvestigationDatabase* database)
    : event_bus_(event_bus), database_(database) {}

bool RadarImportService::import_text(const std::string& text,
                                     const std::string& source,
                                     RadarImportResult& result,
                                     std::string& error, const CancellationToken* cancellation) {
    result = RadarImportResult{};
    error.clear();
    if (cancellation && cancellation->cancelled()) { error = "RADAR import cancelled"; return false; }

    RadarFixture fixture;
    if (!parse_radar_fixture(text, fixture, error)) return false;
    std::set<std::string> host_keys;
    for (const auto& host : fixture.hosts) {
        if (cancellation && cancellation->cancelled()) { error = "RADAR import cancelled"; return false; }
        if (!host_keys.insert(device_key_for(host)).second) {
            error = "RADAR input contains duplicate device identities"; return false;
        }
    }
    struct Transaction {
        InvestigationDatabase* db{nullptr};
        bool active = false;
        ~Transaction() { if (db && active) db->rollback_transaction(); }
    } transaction{database_};
    if (database_) {
        if (!database_->begin_transaction(error)) return false;
        transaction.active = true;
    }
    std::vector<SecurityEvent> publish_after_commit;
    result.hosts = fixture.hosts.size();

    const auto now = unix_time_ms();
    const std::string fixture_name = fixture.name.empty() ? "unnamed fixture" : fixture.name;
    const std::string correlation = "radar-inventory:" + source + ":" + sha256_hex(text);

    SecurityEvent import_event;
    import_event.event_id = stable_id("radar-import", correlation);
    import_event.module = Module::Radar;
    import_event.severity = Severity::Info;
    import_event.event_type = "radar.inventory.imported";
    import_event.timestamp_ms = now;
    import_event.summary = "RADAR inventory imported: " + fixture_name;
    import_event.details_json = std::string{"{\"hosts\":\""} + std::to_string(fixture.hosts.size()) + "\"}";
    import_event.source = source;
    import_event.correlation_id = correlation;

    const bool import_is_new = !database_ || !database_->event_exists(import_event.event_id);
    if (import_is_new) {
        if (database_ && !database_->insert_event(import_event, error)) return false;
        publish_after_commit.push_back(import_event);
    }
    if (import_is_new) ++result.new_events;

    for (const auto& host : fixture.hosts) {
        if (cancellation && cancellation->cancelled()) { error = "RADAR import cancelled"; return false; }
        const std::string host_key = device_key_for(host);
        if (host_key.empty()) continue;
        const std::string device_key = "radar:" + sha256_hex(source) + ":" + host_key;

        SecurityEvent host_event;
        host_event.event_id = stable_id("radar-device", device_key + ':' + radar_device_json(host, source));
        host_event.module = Module::Radar;
        host_event.severity = Severity::Info;
        host_event.event_type = "network.device.observed";
        host_event.timestamp_ms = now;
        host_event.summary = "Device observed: " + (!host.hostname.empty() ? host.hostname : host_key);
        host_event.details_json = radar_device_json(host, source);
        host_event.source = source;
        host_event.correlation_id = correlation;

        const bool host_is_new = !database_ || !database_->event_exists(host_event.event_id);
        if (host_is_new) {
            if (database_ && !database_->insert_event(host_event, error)) return false;
            publish_after_commit.push_back(host_event);
        }
        if (host_is_new) ++result.new_events;

        DeviceRecord device;
        device.device_key = device_key;
        device.ip = host.ip;
        device.mac = host.mac;
        device.hostname = host.hostname;
        device.vendor = host.vendor;
        device.first_seen_ms = now;
        device.last_seen_ms = now;
        device.source = source;
        result.current_devices.push_back(device);
        if (database_) {
            if (!database_->upsert_device(device, error)) return false;
            ++result.devices_upserted;

            if (host_is_new && !database_->insert_observation(host_event.event_id,
                                                              "network.device",
                                                              device_key,
                                                              host_event.details_json,
                                                              error)) {
                return false;
            }
        }
    }

    if (database_) {
        if (cancellation && cancellation->cancelled()) { error = "RADAR import cancelled"; return false; }
        if (!database_->commit_transaction(error)) return false;
        transaction.active = false;
    }
    for (const auto& event : publish_after_commit) event_bus_.publish(event);

    result.database_persisted = database_ && database_->is_open();
    return true;
}

} // namespace spectre::core
