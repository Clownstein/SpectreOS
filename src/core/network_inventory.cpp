// SPDX-License-Identifier: MIT
#include "network_inventory.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace spectre::core {
namespace {

enum class BoundedLineResult { Line, End, TooLong, ReadError };

BoundedLineResult read_bounded_line(std::istream& input, std::string& value, std::size_t maximum) {
    value.clear();
    char character = 0;
    while (input.get(character)) {
        if (character == '\n') return BoundedLineResult::Line;
        if (value.size() >= maximum) return BoundedLineResult::TooLong;
        value.push_back(character);
    }
    if (input.bad()) return BoundedLineResult::ReadError;
    return value.empty() ? BoundedLineResult::End : BoundedLineResult::Line;
}

bool read_first_line(const std::filesystem::path& path, std::string& value) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    if (read_bounded_line(input, value, 128) != BoundedLineResult::Line) return false;
    while (!value.empty() && static_cast<unsigned char>(value.back()) <= 32) value.pop_back();
    return true;
}

std::string lowercase(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

bool valid_mac(const std::string& mac) {
    if (mac.size() != 17) return false;
    for (std::size_t index = 0; index < mac.size(); ++index) {
        if ((index + 1) % 3 == 0) {
            if (mac[index] != ':') return false;
        }
        else if (!std::isxdigit(static_cast<unsigned char>(mac[index]))) {
            return false;
        }
    }
    return mac != "00:00:00:00:00:00";
}

bool valid_ipv4(const std::string& ip) {
    int parts = 0;
    std::size_t digits = 0;
    int value = 0;
    for (const char ch : ip) {
        if (ch == '.') {
            if (digits == 0 || digits > 3 || value > 255) return false;
            ++parts;
            digits = 0;
            value = 0;
            continue;
        }
        if (!std::isdigit(static_cast<unsigned char>(ch))) return false;
        ++digits;
        value = value * 10 + (ch - '0');
    }
    return parts == 3 && digits > 0 && digits <= 3 && value <= 255;
}

} // namespace

NetworkInventoryProbe probe_network_inventory(const std::string& root) {
    NetworkInventoryProbe probe;
    probe.root = root;
    const std::filesystem::path base(root.empty() ? "/" : root);
    std::error_code ec;

    const auto interface_root = base / "sys/class/net";
    if (std::filesystem::exists(interface_root, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(interface_root, ec)) {
            if (ec) break;
            if (probe.interfaces.size() >= 256) { probe.error = "network interface inventory exceeds limit"; return probe; }
            NetworkInterfaceRecord interface;
            interface.name = entry.path().filename().string();
            if (!read_first_line(entry.path() / "address", interface.mac) ||
                !read_first_line(entry.path() / "operstate", interface.operstate)) {
                probe.error = "network interface attributes are unavailable or exceed the 128-byte limit";
                return probe;
            }
            interface.mac = lowercase(interface.mac);
            probe.interfaces.push_back(std::move(interface));
        }
    }
    if (ec) probe.error = ec.message();

    std::ifstream arp(base / "proc/net/arp");
    std::string line;
    if (!arp) {
        if (probe.error.empty()) probe.error = "passive neighbor cache is unavailable";
        return probe;
    }
    const auto header_result = read_bounded_line(arp, line, 4096);
    if (header_result == BoundedLineResult::Line) {
        std::size_t rows = 0;
        std::unordered_set<std::string> seen;
        for (;;) {
            const auto line_result = read_bounded_line(arp, line, 4096);
            if (line_result == BoundedLineResult::End) break;
            if (line_result == BoundedLineResult::TooLong) {
                probe.error = "passive neighbor cache line exceeds the 4,096-byte limit";
                return probe;
            }
            if (line_result == BoundedLineResult::ReadError) {
                probe.error = "unable to read passive neighbor cache";
                return probe;
            }
            if (++rows > 16384) {
                probe.error = "passive neighbor cache exceeds limit";
                return probe;
            }
            std::istringstream fields(line);
            NetworkNeighborRecord neighbor;
            std::string hardware_type;
            std::string mask;
            if (!(fields >> neighbor.ip >> hardware_type >> neighbor.flags >> neighbor.mac >> mask >> neighbor.interface_name)) continue;
            if (neighbor.interface_name.size() > 128) continue;
            try {
                std::size_t consumed = 0;
                const auto flags = std::stoul(neighbor.flags, &consumed, 0);
                if (consumed != neighbor.flags.size() || (flags & 0x2U) == 0) continue;
            } catch (...) { continue; }
            neighbor.mac = lowercase(neighbor.mac);
            if (!valid_ipv4(neighbor.ip) || !valid_mac(neighbor.mac)) continue;
            const auto identity = neighbor.interface_name + '\n' + neighbor.ip + '\n' + neighbor.mac;
            if (seen.insert(identity).second) {
                if (probe.neighbors.size() >= 4096) { probe.error = "passive neighbor inventory exceeds limit"; return probe; }
                probe.neighbors.push_back(std::move(neighbor));
            }
        }
    }
    else {
        if (header_result == BoundedLineResult::TooLong)
            probe.error = "passive neighbor cache header exceeds the 4,096-byte limit";
        else if (header_result == BoundedLineResult::ReadError)
            probe.error = "unable to read passive neighbor cache header";
        else
            probe.error = "passive neighbor cache header unavailable";
        return probe;
    }
    if (arp.bad()) { probe.error = "unable to read passive neighbor cache"; return probe; }

    std::sort(probe.interfaces.begin(), probe.interfaces.end(), [](const auto& left, const auto& right) {
        return left.name < right.name;
    });
    std::sort(probe.neighbors.begin(), probe.neighbors.end(), [](const auto& left, const auto& right) {
        if (left.interface_name != right.interface_name) return left.interface_name < right.interface_name;
        return left.ip < right.ip;
    });
    return probe;
}

bool select_network_interface(const NetworkInventoryProbe& input, const std::string& name,
                              NetworkInventoryProbe& selected, std::string& error) {
    selected = NetworkInventoryProbe{}; error.clear();
    if (!input.error.empty()) { error = input.error; return false; }
    const auto it = std::find_if(input.interfaces.begin(), input.interfaces.end(), [&](const auto& item) { return item.name == name; });
    if (name.empty() || it == input.interfaces.end()) { error = "selected network interface not found"; return false; }
    selected.root = input.root;
    selected.interfaces.push_back(*it);
    for (const auto& neighbor : input.neighbors) if (neighbor.interface_name == name) selected.neighbors.push_back(neighbor);
    return true;
}

std::string network_inventory_as_fixture_text(const NetworkInventoryProbe& probe) {
    std::ostringstream text;
    text << "name=Passive neighbor cache inventory\n";
    text << "captured_at=runtime\n\n";
    for (const auto& neighbor : probe.neighbors) {
        text << "host\n";
        text << "ip=" << neighbor.ip << '\n';
        text << "mac=" << neighbor.mac << '\n';
        text << "hostname=\n";
        text << "vendor=\n";
        text << "end\n\n";
    }
    return text.str();
}

} // namespace spectre::core
