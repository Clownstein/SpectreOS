/*
 * SPDX-License-Identifier: MIT
 */
#include "display_output.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <system_error>

namespace platform::display {
namespace {

constexpr std::size_t kMaxDirectoryEntries = 4096;
constexpr std::size_t kMaxConnectors = 64;
constexpr std::size_t kMaxDisplayLineBytes = 256;

std::string sanitize(std::string value) {
    std::replace_if(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    }, '?');
    return value;
}

std::string read_text(const std::filesystem::path& path, bool& truncated) {
    std::ifstream input(path);
    if (!input) return {};
    std::array<char, kMaxDisplayLineBytes + 1> buffer{};
    input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (input.bad() || (input.fail() && !input.eof())) {
        truncated = true;
        return {};
    }
    return sanitize(std::string(buffer.data()));
}

std::vector<std::string> read_lines(const std::filesystem::path& path,
                                    bool& truncated,
                                    std::size_t limit = 8) {
    std::ifstream input(path);
    std::vector<std::string> lines;
    std::array<char, kMaxDisplayLineBytes + 1> buffer{};
    while (lines.size() < limit && input) {
        input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        if (input.bad() || (input.fail() && !input.eof())) {
            truncated = true;
            break;
        }
        if (input.gcount() == 0 && input.eof()) break;
        lines.push_back(sanitize(std::string(buffer.data())));
    }
    if (lines.size() == limit && !input.eof()) {
        input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        if (input.gcount() != 0 || (input.fail() && !input.eof())) truncated = true;
    }
    return lines;
}

bool connector_name(const std::string& name) {
    if (name.rfind("card", 0) != 0) return false;
    const auto dash = name.find('-');
    if (dash == std::string::npos || dash + 1 >= name.size()) return false;
    const auto type = name.substr(dash + 1);
    return type.rfind("HDMI", 0) == 0 || type.rfind("DSI", 0) == 0 ||
           type.rfind("DP", 0) == 0 || type.rfind("eDP", 0) == 0 ||
           type.rfind("Composite", 0) == 0 || type.rfind("Virtual", 0) == 0;
}

} // namespace

bool DisplayConnector::connected() const {
    return status == "connected";
}

bool DisplayOutputInventory::has_connected_external_output() const {
    return std::any_of(connectors.begin(), connectors.end(), [](const auto& connector) {
        const bool external = connector.name.find("HDMI") != std::string::npos ||
                              connector.name.find("DP") != std::string::npos;
        return external && connector.connected();
    });
}

DisplayOutputInventory probe_display_outputs(const std::filesystem::path& drm_root) {
    DisplayOutputInventory inventory;
    std::error_code ec;
    if (!std::filesystem::exists(drm_root, ec)) {
        if (ec) inventory.error = "unable to inspect DRM directory";
        return inventory;
    }
    std::filesystem::directory_iterator iterator(drm_root, ec), end;
    if (ec) {
        inventory.error = "unable to enumerate DRM directory";
        return inventory;
    }
    std::size_t entries = 0;
    while (!ec && iterator != end) {
        if (++entries > kMaxDirectoryEntries) {
            inventory.truncated = true;
            break;
        }
        const auto path = iterator->path();
        const auto name = path.filename().string();
        if (!connector_name(name)) {
            iterator.increment(ec);
            continue;
        }
        if (inventory.connectors.size() >= kMaxConnectors) {
            inventory.truncated = true;
            break;
        }
        DisplayConnector connector;
        connector.name = name;
        connector.path = path.string();
        connector.status = read_text(path / "status", inventory.truncated);
        connector.enabled = read_text(path / "enabled", inventory.truncated);
        connector.modes = read_lines(path / "modes", inventory.truncated);
        inventory.connectors.push_back(std::move(connector));
        iterator.increment(ec);
    }
    if (ec) inventory.error = "DRM enumeration ended with an error";
    std::sort(inventory.connectors.begin(), inventory.connectors.end(), [](const auto& left, const auto& right) {
        return left.name < right.name;
    });
    return inventory;
}

DisplayOutputInventory probe_system_display_outputs() {
    return probe_display_outputs("/sys/class/drm");
}

std::string summarize_display_outputs(const DisplayOutputInventory& inventory) {
    if (inventory.connectors.empty()) {
        if (!inventory.error.empty()) return "DRM inventory unavailable: " + inventory.error;
        return inventory.truncated ? "no DRM connectors (inventory truncated)" : "no DRM connectors";
    }
    std::ostringstream out;
    bool first = true;
    for (const auto& connector : inventory.connectors) {
        if (!first) out << ", ";
        first = false;
        out << connector.name << ':' << (connector.status.empty() ? "unknown" : connector.status);
        if (!connector.modes.empty()) out << ' ' << connector.modes.front();
    }
    if (inventory.truncated) out << " (inventory truncated)";
    if (!inventory.error.empty()) out << " (partial: " << inventory.error << ')';
    return out.str();
}

} // namespace platform::display
