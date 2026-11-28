/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#include "device_status.h"
#include "power_supply.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#ifndef APP_NETWORK_CLASS_ROOT
#define APP_NETWORK_CLASS_ROOT "/sys/class/net"
#endif

#ifndef APP_WIRELESS_STATUS_PATH
#define APP_WIRELESS_STATUS_PATH "/proc/net/wireless"
#endif

namespace platform {
namespace {

constexpr std::size_t kMaxNetworkInterfaces = 256;
constexpr std::size_t kMaxWirelessRows = 256;
constexpr std::size_t kMaxStatusLineBytes = 512;

std::string trim(std::string value) {
    const auto not_space = [](unsigned char ch) { return std::isspace(ch) == 0; };
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), not_space));
    value.erase(std::find_if(value.rbegin(), value.rend(), not_space).base(), value.end());
    return value;
}

int32_t read_int_file(const std::filesystem::path& path, int32_t fallback = -1) {
    std::ifstream file(path);
    int32_t value = fallback;
    return file >> value ? value : fallback;
}

void read_battery(DeviceStatus& status) {
    for (const auto& supply : power::read_system_power_supplies()) {
        if (supply.type != "Battery") continue;
        status.battery_percent = supply.capacity_percent;
        status.battery_present = supply.present || supply.capacity_percent >= 0;
        status.battery_charging = supply.charging;
        return;
    }
}

void read_wifi_strength(DeviceStatus& status, const std::string& interface_name) {
    std::ifstream file(APP_WIRELESS_STATUS_PATH);
    std::array<char, kMaxStatusLineBytes + 1> buffer{};
    std::size_t rows = 0;
    while (file && rows < kMaxWirelessRows) {
        file.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        if (file.bad() || (file.fail() && !file.eof())) return;
        if (file.gcount() == 0 && file.eof()) break;
        ++rows;
        const std::string line(buffer.data());
        const auto colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        if (trim(line.substr(0, colon)) != interface_name) {
            continue;
        }
        std::istringstream values(line.substr(colon + 1));
        std::string state;
        double quality = -1.0;
        if (values >> state >> quality) {
            status.wifi_strength_percent = std::clamp(static_cast<int32_t>(quality * 100.0 / 70.0), 0, 100);
            return;
        }
    }
}

void read_network(DeviceStatus& status) {
    const std::filesystem::path root(APP_NETWORK_CLASS_ROOT);
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        return;
    }

    std::string connected_wifi_interface;
    std::filesystem::directory_iterator iterator(root, ec), end;
    if (ec) return;
    std::size_t entries = 0;
    while (!ec && iterator != end && entries < kMaxNetworkInterfaces) {
        ++entries;
        const auto path = iterator->path();
        if (path.filename() == "lo") {
            iterator.increment(ec);
            continue;
        }

        const bool wireless = std::filesystem::exists(path / "wireless", ec);
        const bool connected = read_int_file(path / "carrier", 0) == 1;
        if (wireless) {
            status.wifi_present = true;
            status.wifi_connected |= connected;
            if (connected && connected_wifi_interface.empty()) {
                connected_wifi_interface = path.filename().string();
            }
        }
        else if (read_int_file(path / "type") == 1) {
            status.ethernet_present = true;
            status.ethernet_connected |= connected;
        }
        if (ec) break;
        iterator.increment(ec);
    }
    if (!connected_wifi_interface.empty()) {
        read_wifi_strength(status, connected_wifi_interface);
    }
}

} // namespace

DeviceStatus read_device_status() {
#if USE_DESKTOP
    // Desktop values are deliberately absent rather than idealized: host
    // network/battery state is not CardputerZero hardware telemetry.
    return DeviceStatus{};
#else
    DeviceStatus status;
    read_network(status);
    read_battery(status);
    return status;
#endif
}

} // namespace platform
