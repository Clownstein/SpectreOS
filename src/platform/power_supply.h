/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace platform::power {

struct PowerSupplyInfo {
    std::string name;
    std::string type;
    std::string status;
    std::string path;
    bool present{false};
    bool charging{false};
    bool discharging{false};
    int32_t capacity_percent{-1};
    std::int64_t charge_now_uah{-1};
    std::int64_t charge_full_uah{-1};
    std::int64_t voltage_now_uv{-1};
    std::int64_t current_now_ua{-1};
};

std::vector<PowerSupplyInfo> read_power_supplies(const std::filesystem::path& root,
                                                 bool* truncated = nullptr,
                                                 std::string* error = nullptr);
std::vector<PowerSupplyInfo> read_system_power_supplies(bool* truncated = nullptr,
                                                        std::string* error = nullptr);
std::string summarize_power_supplies(const std::vector<PowerSupplyInfo>& supplies,
                                     bool truncated = false,
                                     const std::string& error = {});

} // namespace platform::power
