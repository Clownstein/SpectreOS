/*
 * SPDX-License-Identifier: MIT
 */
#include "power_supply.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <sstream>

#ifndef APP_POWER_SUPPLY_ROOT
#define APP_POWER_SUPPLY_ROOT "/sys/class/power_supply"
#endif

namespace platform::power {
namespace {

constexpr std::size_t kMaxPowerSupplyEntries = 4096;
constexpr std::size_t kMaxPowerSupplies = 64;
constexpr std::size_t kMaxPowerSupplyTextBytes = 512;

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

bool read_text(const std::filesystem::path& path, std::string& value) {
    std::ifstream input(path);
    if (!input) return false;
    std::array<char, kMaxPowerSupplyTextBytes + 1> buffer{};
    input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (input.bad() || (input.fail() && !input.eof())) return false;
    value.assign(buffer.data());
    std::replace_if(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    }, '?');
    value = trim(value);
    return true;
}

std::int64_t read_integer(const std::filesystem::path& path, std::int64_t fallback = -1) {
    std::ifstream input(path);
    std::int64_t value = fallback;
    return input >> value ? value : fallback;
}

PowerSupplyInfo read_supply(const std::filesystem::path& path) {
    PowerSupplyInfo info;
    info.name = path.filename().string();
    info.path = path.string();
    read_text(path / "type", info.type);
    read_text(path / "status", info.status);
    info.capacity_percent = static_cast<int32_t>(read_integer(path / "capacity"));
    info.charge_now_uah = read_integer(path / "charge_now");
    info.charge_full_uah = read_integer(path / "charge_full");
    info.voltage_now_uv = read_integer(path / "voltage_now");
    info.current_now_ua = read_integer(path / "current_now");
    const auto present = read_integer(path / "present", info.type == "Battery" ? 1 : 0);
    info.present = present == 1;
    info.charging = info.status == "Charging" || info.status == "Full";
    info.discharging = info.status == "Discharging";
    return info;
}

} // namespace

std::vector<PowerSupplyInfo> read_power_supplies(const std::filesystem::path& root,
                                                 bool* truncated,
                                                 std::string* error) {
    std::vector<PowerSupplyInfo> supplies;
    if (truncated) *truncated = false;
    if (error) error->clear();
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        if (ec && error) *error = "unable to inspect power-supply directory";
        return supplies;
    }
    std::filesystem::directory_iterator iterator(root, ec), end;
    if (ec) {
        if (error) *error = "unable to enumerate power-supply directory";
        return supplies;
    }
    std::size_t entries = 0;
    while (!ec && iterator != end) {
        if (++entries > kMaxPowerSupplyEntries) {
            if (truncated) *truncated = true;
            break;
        }
        const bool is_directory = iterator->is_directory(ec);
        if (ec) break;
        if (is_directory) {
            if (supplies.size() >= kMaxPowerSupplies) {
                if (truncated) *truncated = true;
                break;
            }
            supplies.push_back(read_supply(iterator->path()));
        }
        iterator.increment(ec);
    }
    if (ec && error) *error = "power-supply enumeration ended with an error";
    std::sort(supplies.begin(), supplies.end(), [](const auto& left, const auto& right) {
        return left.name < right.name;
    });
    return supplies;
}

std::vector<PowerSupplyInfo> read_system_power_supplies(bool* truncated, std::string* error) {
    return read_power_supplies(APP_POWER_SUPPLY_ROOT, truncated, error);
}

std::string summarize_power_supplies(const std::vector<PowerSupplyInfo>& supplies,
                                     bool truncated,
                                     const std::string& error) {
    if (supplies.empty()) {
        if (!error.empty()) return "power-supply inventory unavailable: " + error;
        return truncated ? "no power-supply entries (inventory truncated)" : "no power-supply entries";
    }
    std::ostringstream out;
    bool first = true;
    for (const auto& supply : supplies) {
        if (!first) out << "; ";
        first = false;
        out << supply.name;
        if (!supply.type.empty()) out << ':' << supply.type;
        if (supply.capacity_percent >= 0) out << ' ' << supply.capacity_percent << '%';
        if (!supply.status.empty()) out << ' ' << supply.status;
    }
    if (truncated) out << " (inventory truncated)";
    if (!error.empty()) out << " (partial: " << error << ')';
    return out.str();
}

} // namespace platform::power
