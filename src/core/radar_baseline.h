/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "investigation_database.h"
#include <chrono>

#include <cstddef>
#include <string>
#include <vector>

namespace spectre::core {

class RadarBaselineApproval {
public:
    void arm(const std::string& source, const std::string& baseline_id,
             const std::vector<DeviceRecord>& devices, std::chrono::steady_clock::time_point now);
    bool confirm(const std::string& source, const std::string& baseline_id,
                 const std::vector<DeviceRecord>& devices, std::chrono::steady_clock::time_point now);
    void reset();
private:
    std::string source_, baseline_id_, digest_;
    std::chrono::steady_clock::time_point deadline_{};
};

enum class RadarDeviceChangeType {
    Added,
    Removed,
    Changed,
};

struct RadarDeviceChange {
    RadarDeviceChangeType type{RadarDeviceChangeType::Added};
    std::string device_key;
    DeviceRecord before;
    DeviceRecord after;
};

struct RadarBaselineDiff {
    std::vector<RadarDeviceChange> changes;

    [[nodiscard]] std::size_t added_count() const;
    [[nodiscard]] std::size_t removed_count() const;
    [[nodiscard]] std::size_t changed_count() const;
    [[nodiscard]] bool empty() const;
};

RadarBaselineDiff compare_device_sets(const std::vector<DeviceRecord>& baseline,
                                      const std::vector<DeviceRecord>& current);

const char* radar_change_type_name(RadarDeviceChangeType type);

} // namespace spectre::core
