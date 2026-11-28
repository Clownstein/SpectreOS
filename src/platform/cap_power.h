/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <filesystem>
#include <string>

namespace platform::cap {

struct CapPowerStatus {
    std::string path;
    bool present{false};
    bool enabled{false};
    int brightness{-1};
};

CapPowerStatus read_cap_power_status(const std::filesystem::path& control_path);
CapPowerStatus read_system_cap_power_status();
std::string summarize_cap_power_status(const CapPowerStatus& status);

class CapPowerManager {
public:
    explicit CapPowerManager(std::filesystem::path control_path);

    bool enabled(bool& enabled, std::string& error) const;
    bool acquire(const std::string& owner, std::string& error);
    bool release(const std::string& owner, bool allow_power_off, std::string& error);
    [[nodiscard]] int owner_count() const;

private:
    bool write_enabled(bool enabled, std::string& error) const;

    std::filesystem::path control_path_;
    int owner_count_{0};
};

} // namespace platform::cap
