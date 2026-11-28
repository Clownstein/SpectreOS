/*
 * SPDX-License-Identifier: MIT
 */
#include "radar_baseline.h"
#include "sha256.h"

#include <algorithm>
#include <map>

namespace spectre::core {
namespace {

std::map<std::string, DeviceRecord> by_key(const std::vector<DeviceRecord>& devices) {
    std::map<std::string, DeviceRecord> result;
    for (const auto& device : devices) {
        if (!device.device_key.empty()) result[device.device_key] = device;
    }
    return result;
}

bool materially_different(const DeviceRecord& a, const DeviceRecord& b) {
    return a.ip != b.ip || a.mac != b.mac || a.hostname != b.hostname || a.vendor != b.vendor;
}

std::size_t count_type(const RadarBaselineDiff& diff, RadarDeviceChangeType type) {
    return static_cast<std::size_t>(std::count_if(diff.changes.begin(), diff.changes.end(), [type](const auto& change) {
        return change.type == type;
    }));
}

std::string snapshot_digest(const std::vector<DeviceRecord>& devices) {
    const auto sorted = by_key(devices);
    std::string encoded;
    const auto append = [&](const std::string& value) {
        encoded += std::to_string(value.size()) + ":" + value;
    };
    for (const auto& entry : sorted) {
        const auto& device = entry.second;
        append(device.device_key); append(device.ip); append(device.mac); append(device.hostname); append(device.vendor);
    }
    return sha256_hex(encoded);
}

} // namespace

void RadarBaselineApproval::arm(const std::string& source, const std::string& baseline_id,
                                const std::vector<DeviceRecord>& devices, std::chrono::steady_clock::time_point now) {
    source_ = source; baseline_id_ = baseline_id; digest_ = snapshot_digest(devices);
    deadline_ = now + std::chrono::seconds(90);
}

bool RadarBaselineApproval::confirm(const std::string& source, const std::string& baseline_id,
                                    const std::vector<DeviceRecord>& devices, std::chrono::steady_clock::time_point now) {
    const bool approved = !digest_.empty() && source_ == source && baseline_id_ == baseline_id &&
                          now <= deadline_ && digest_ == snapshot_digest(devices);
    reset();
    return approved;
}

void RadarBaselineApproval::reset() { source_.clear(); baseline_id_.clear(); digest_.clear(); deadline_ = {}; }

std::size_t RadarBaselineDiff::added_count() const { return count_type(*this, RadarDeviceChangeType::Added); }
std::size_t RadarBaselineDiff::removed_count() const { return count_type(*this, RadarDeviceChangeType::Removed); }
std::size_t RadarBaselineDiff::changed_count() const { return count_type(*this, RadarDeviceChangeType::Changed); }
bool RadarBaselineDiff::empty() const { return changes.empty(); }

RadarBaselineDiff compare_device_sets(const std::vector<DeviceRecord>& baseline,
                                      const std::vector<DeviceRecord>& current) {
    RadarBaselineDiff diff;
    const auto baseline_map = by_key(baseline);
    const auto current_map = by_key(current);

    for (const auto& [key, current_device] : current_map) {
        const auto it = baseline_map.find(key);
        if (it == baseline_map.end()) {
            diff.changes.push_back({RadarDeviceChangeType::Added, key, DeviceRecord{}, current_device});
        }
        else if (materially_different(it->second, current_device)) {
            diff.changes.push_back({RadarDeviceChangeType::Changed, key, it->second, current_device});
        }
    }

    for (const auto& [key, baseline_device] : baseline_map) {
        if (current_map.find(key) == current_map.end()) {
            diff.changes.push_back({RadarDeviceChangeType::Removed, key, baseline_device, DeviceRecord{}});
        }
    }
    return diff;
}

const char* radar_change_type_name(RadarDeviceChangeType type) {
    switch (type) {
        case RadarDeviceChangeType::Added: return "added";
        case RadarDeviceChangeType::Removed: return "removed";
        case RadarDeviceChangeType::Changed: return "changed";
    }
    return "unknown";
}

} // namespace spectre::core
